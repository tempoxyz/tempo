use crate::tt_2d_pool::{AA2dTransactionId, AASequenceId};
use alloy_consensus::{
    BlobTransactionValidationError, Transaction, crypto::RecoveryError, transaction::TxHashRef,
};
use alloy_eips::{
    eip2718::{Encodable2718, Typed2718},
    eip2930::AccessList,
    eip4844::env_settings::KzgSettings,
    eip7594::BlobTransactionSidecarVariant,
    eip7702::SignedAuthorization,
};
use alloy_primitives::{
    Address, B256, Bytes, TxHash, TxKind, U256, bytes, keccak256,
    map::{AddressMap, AddressSet},
};
use evm2::registry::HandlerError;
use reth_evm::{SenderRecoveryCache, execute::WithTxEnv};
use reth_primitives_traits::{InMemorySize, Recovered, SignerRecoverable};
use reth_transaction_pool::{
    EthBlobTransactionSidecar, EthPoolTransaction, EthPooledTransaction, PoolTransaction,
    error::{InvalidPoolTransactionError, PoolTransactionError, RawPoolTransactionError},
};
use std::{
    convert::Infallible,
    fmt::Debug,
    sync::{Arc, OnceLock},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::PaymentSlots;
use tempo_evm::{
    ResolvedFeeToken, TempoInvalidTransaction, TempoTxEnv,
    transaction_error::ConfigurableAccountError,
};
use tempo_precompiles::{
    DEFAULT_FEE_TOKEN,
    nonce::NonceManager,
    storage::StorageKey,
    tip20::{TIP20Token, tip20_slots},
    tip403_registry::tip403_registry_slots,
};
use tempo_primitives::{
    TEMPO_TX_TYPE_ID, TempoTxEnvelope,
    transaction::{
        InvalidValidAfter, InvalidValidBefore, SignatureType, calc_gas_balance_spending,
    },
};
use thiserror::Error;

/// Largest encoded Tempo transaction (`0x76`) the pool recovers or admits, in bytes.
///
/// TIP-1190 caps SLH-DSA transactions at this size. Raw submissions above it are rejected before
/// they are decoded or their sender recovered. `--txpool.max-tx-input-bytes` can lower the
/// admission limit for Tempo transactions, not raise it.
pub const MAX_AA_TX_ENCODED_BYTES: usize = 256 * 1024;

/// Tempo pooled transaction representation.
///
/// This is a wrapper around the regular ethereum [`EthPooledTransaction`], but with tempo specific implementations.
#[derive(Debug, Clone)]
pub struct TempoPooledTransaction {
    inner: EthPooledTransaction<TempoTxEnvelope>,
    /// Cached cost of the transaction in the fee token.
    fee_token_cost: U256,
    /// Cached T5-T14 payment classification for efficient block building.
    // TODO: remove after T15 is active.
    is_payment_v2: bool,
    /// Cached T15+ payment classification for efficient block building.
    is_payment_v3: bool,
    /// Precomputed sender-scoped hash used to deduplicate expiring nonce transactions.
    expiring_nonce_hash: Option<B256>,
    /// Cached slot of the 2D nonce, if any.
    nonce_key_slot: OnceLock<Option<U256>>,
    /// Cached `expiring_nonce_seen` storage slot for expiring nonce transactions.
    expiring_nonce_slot: OnceLock<Option<U256>>,
    /// Cached prepared [`TempoTxEnv`] for payload building.
    tx_env: OnceLock<TempoTxEnv>,
    /// Keychain key expiry timestamp (set during validation for keychain-signed txs).
    ///
    /// `Some(expiry)` for keychain transactions where expiry < u64::MAX (finite expiry).
    /// `None` for non-keychain transactions or keys that never expire.
    key_expiry: OnceLock<Option<u64>>,
    /// Resolved fee token cached at validation time.
    ///
    /// Used by `keychain_subject()` so pool maintenance matches against the same token
    /// that was validated without requiring state access.
    resolved_fee_token: OnceLock<ResolvedFeeToken>,
    /// Cached keychain subject for the signer of an inline `KeyAuthorization`.
    key_authorization_signer_subject: OnceLock<Option<KeychainSubject>>,
    /// Cached target key of an inline `KeyAuthorization`.
    key_authorization_target_subject: OnceLock<Option<KeyAuthorizationTargetSubject>>,
    /// Cached TIP20 balance storage slot for the fee payer.
    ///
    /// Stores `(fee_token, balance_slot)` so the payload builder's state-aware iterator
    /// can check if the fee payer's balance was modified without recomputing the keccak.
    fee_balance_slot: OnceLock<Option<(Address, U256)>>,
}

impl TempoPooledTransaction {
    /// Creates a pooled transaction from a recovered consensus transaction.
    pub fn new(transaction: Recovered<TempoTxEnvelope>) -> Self {
        let encoded_length = transaction.encode_2718_len();
        Self::new_with_encoded_length(transaction, encoded_length)
    }

    /// Rejects a raw Tempo transaction larger than `limit` bytes, before it is decoded or its
    /// sender recovered.
    pub fn ensure_raw_aa_size(
        data: &[u8],
        limit: usize,
    ) -> Result<(), InvalidPoolTransactionError> {
        if data.first() == Some(&TEMPO_TX_TYPE_ID) && data.len() > limit {
            return Err(InvalidPoolTransactionError::OversizedData {
                size: data.len(),
                limit,
            });
        }
        Ok(())
    }

    /// Rejects a Tempo transaction signed with a signature type that `spec` doesn't accept, such as
    /// SLH-DSA or ML-DSA before T15
    /// ([`AASigned::signature_types_active_at`](tempo_primitives::AASigned::signature_types_active_at)).
    ///
    /// Only inspects signature types, so a caller running it before sender recovery never pays
    /// for verifying signatures of a transaction execution would reject.
    pub fn ensure_signature_types_active(
        transaction: &TempoTxEnvelope,
        spec: TempoHardfork,
    ) -> Result<(), InvalidPoolTransactionError> {
        if transaction
            .as_aa()
            .is_some_and(|aa| !aa.signature_types_active_at(spec))
        {
            return Err(InvalidPoolTransactionError::other(
                TempoPoolTransactionError::Evm(
                    ConfigurableAccountError::InactiveSignatureType.into(),
                ),
            ));
        }
        Ok(())
    }

    fn from_raw_transaction(
        data: &[u8],
        cache: Option<&SenderRecoveryCache>,
    ) -> Result<Self, RawPoolTransactionError> {
        Self::ensure_raw_aa_size(data, MAX_AA_TX_ENCODED_BYTES)
            .map_err(RawPoolTransactionError::other)?;
        let transaction = Self::decode_raw_transaction(data)?;
        let recover = |tx: &TempoTxEnvelope| match tx {
            TempoTxEnvelope::AA(aa) => aa
                .recover_signer_with_expiring_nonce_hash()
                .map(|(signer, _)| signer),
            _ => tx.recover_signer(),
        };
        let signer = match cache {
            Some(cache) => cache.recover_with(&transaction, recover),
            None => recover(&transaction),
        }
        .map_err(|_| RawPoolTransactionError::InvalidTransactionSignature)?;

        Ok(Self::new_with_encoded_length(
            Recovered::new_unchecked(transaction, signer),
            data.len(),
        ))
    }

    fn new_with_encoded_length(
        transaction: Recovered<TempoTxEnvelope>,
        encoded_length: usize,
    ) -> Self {
        // Combined recovery already populated this hash on a miss. A sender-cache hit still needs it.
        let expiring_nonce_hash = transaction.as_aa().and_then(|tx| {
            tx.tx()
                .is_expiring_nonce_tx()
                .then(|| tx.expiring_nonce_hash(transaction.signer()))
        });
        // V2 is strictly narrower than V3, so it only needs checking for V3 payments.
        let is_payment_v3 = transaction.is_payment_v3();
        let is_payment_v2 = is_payment_v3 && transaction.is_payment_v2();
        let value = transaction.value();
        let cost =
            calc_gas_balance_spending(transaction.gas_limit(), transaction.max_fee_per_gas())
                .saturating_add(value);
        let fee_token_cost = cost - value;
        let in_memory_size = transaction.size() + cached_tx_env_size(&transaction);
        Self {
            inner: EthPooledTransaction {
                transaction,
                cost,
                encoded_length,
                blobless_encoded_length: None,
                in_memory_size,
                blob_sidecar: EthBlobTransactionSidecar::None,
                blob_cell_availability: None,
            },
            fee_token_cost,
            is_payment_v2,
            is_payment_v3,
            expiring_nonce_hash,
            nonce_key_slot: OnceLock::new(),
            expiring_nonce_slot: OnceLock::new(),
            tx_env: OnceLock::new(),
            key_expiry: OnceLock::new(),
            resolved_fee_token: OnceLock::new(),
            key_authorization_signer_subject: OnceLock::new(),
            key_authorization_target_subject: OnceLock::new(),
            fee_balance_slot: OnceLock::new(),
        }
    }

    /// Get the cost of the transaction in the fee token.
    #[inline]
    pub const fn fee_token_cost(&self) -> U256 {
        self.fee_token_cost
    }

    /// Returns a reference to inner [`TempoTxEnvelope`].
    pub fn inner(&self) -> &Recovered<TempoTxEnvelope> {
        &self.inner.transaction
    }

    /// Resolves the transaction fee payer.
    ///
    /// This reuses the cached transaction environment once validation has prepared it,
    /// so repeated pool-maintenance checks do not recover the fee payer again.
    pub fn fee_payer(&self) -> Result<Address, RecoveryError> {
        if let Some(tx_env) = self.cached_tx_env() {
            return tx_env.fee_payer().map_err(|_| RecoveryError::new());
        }

        self.inner().fee_payer(self.inner().signer())
    }

    /// Returns true if this is an AA transaction
    pub fn is_aa(&self) -> bool {
        self.inner().is_aa()
    }

    /// Returns the nonce key of this transaction if it's an [`AASigned`](tempo_primitives::AASigned) transaction.
    pub fn nonce_key(&self) -> Option<U256> {
        self.inner.transaction.nonce_key()
    }

    /// Returns a reference to the nonce key if this is an [`AASigned`](tempo_primitives::AASigned) transaction.
    pub fn nonce_key_ref(&self) -> Option<&U256> {
        self.inner.transaction.nonce_key_ref()
    }

    /// Returns the storage slot for the nonce key of this transaction.
    pub fn nonce_key_slot(&self) -> Option<U256> {
        *self.nonce_key_slot.get_or_init(|| {
            let nonce_key = self.nonce_key()?;
            let sender = self.sender();
            let slot = NonceManager::new().nonces[sender][nonce_key].slot();
            Some(slot)
        })
    }

    /// Returns whether this is a payment transaction according to the T5-T14 builder criteria.
    pub fn is_payment_v2(&self) -> bool {
        self.is_payment_v2
    }

    /// Returns whether this is a payment transaction according to the T15+ builder criteria.
    pub fn is_payment_v3(&self) -> bool {
        self.is_payment_v3
    }

    /// Returns true if this AA transaction's nonce is tracked by the `NonceManager` rather than
    /// by the account's protocol nonce: `nonce key != 0` (includes expiring nonce txs)
    pub fn is_aa_2d(&self) -> bool {
        self.inner
            .transaction
            .as_aa()
            .is_some_and(|tx| !tx.tx().nonce_key.is_zero())
    }

    /// Returns true if this is an expiring nonce transaction.
    pub fn is_expiring_nonce(&self) -> bool {
        self.expiring_nonce_hash.is_some()
    }

    /// Extracts the keychain subject (account, key_id, fee_token) from this transaction.
    ///
    /// Returns `None` if:
    /// - This is not an AA transaction
    /// - The signature is not a keychain signature
    /// - The key_id cannot be recovered from the signature
    ///
    /// Used for matching transactions against revocation and spending limit events.
    pub fn keychain_subject(&self) -> Option<KeychainSubject> {
        let aa_tx = self.inner().as_aa()?;
        let keychain_sig = aa_tx.signature().as_keychain()?;
        let key_id = aa_tx.access_key_id()?.ok()?;
        let fee_token = self.effective_fee_token();
        Some(KeychainSubject {
            account: keychain_sig.user_address,
            key_id,
            fee_token,
        })
    }

    /// Extracts the keychain subject for the signer of an inline `KeyAuthorization`.
    ///
    /// Used for revocation matching: if the access key that signed an inline authorization is
    /// revoked while the transaction is still in the pool, the transaction must be revalidated.
    pub fn key_authorization_signer_subject(&self) -> Option<KeychainSubject> {
        *self.key_authorization_signer_subject.get_or_init(|| {
            let aa_tx = self.inner().as_aa()?;
            let key_authorization = aa_tx.tx().key_authorization.as_ref()?;
            let key_id = key_authorization.recover_signer().ok()?;
            let account = key_authorization
                .authorization()
                .account
                .unwrap_or(*self.sender_ref());
            let fee_token = self.effective_fee_token();
            Some(KeychainSubject {
                account,
                key_id,
                fee_token,
            })
        })
    }

    /// Extracts the target key of an inline `KeyAuthorization`.
    ///
    /// Used for matching pending authorizations against key status changes emitted by
    /// already-included authorizations or revocations.
    pub fn key_authorization_target_subject(&self) -> Option<KeyAuthorizationTargetSubject> {
        *self.key_authorization_target_subject.get_or_init(|| {
            let aa_tx = self.inner().as_aa()?;
            let key_authorization = aa_tx.tx().key_authorization.as_ref()?;
            let account = key_authorization
                .authorization()
                .account
                .unwrap_or(*self.sender_ref());
            Some(KeyAuthorizationTargetSubject {
                account,
                key_id: key_authorization.authorization().key_id,
            })
        })
    }

    /// Extracts the TIP-1053 key-authorization witness carried by this transaction, if any.
    pub fn key_authorization_witness_subject(&self) -> Option<KeyAuthorizationWitnessSubject> {
        let aa_tx = self.inner().as_aa()?;
        let witness = aa_tx
            .tx()
            .key_authorization
            .as_ref()?
            .authorization()
            .witness()?;
        Some(KeyAuthorizationWitnessSubject {
            account: *self.sender_ref(),
            witness,
        })
    }

    /// Returns the pool's identifier for this transaction: its sender's nonce lane and its nonce
    /// in that lane.
    ///
    /// Non-AA transactions use the protocol nonce, which is the lane of nonce key 0.
    pub fn lane_transaction_id(&self) -> AA2dTransactionId {
        let seq_id = AASequenceId {
            address: self.sender(),
            nonce_key: self.nonce_key().unwrap_or_default(),
        };
        AA2dTransactionId {
            seq_id,
            nonce: self.nonce(),
        }
    }

    /// Computes the [`TempoTxEnv`] for this transaction.
    pub(crate) fn tx_env_slow(&self) -> TempoTxEnv {
        TempoTxEnv::from(self.inner().clone())
    }

    /// Pre-computes and caches the [`TempoTxEnv`].
    ///
    /// This should be called during validation to prepare the transaction environment
    /// ahead of time, avoiding it during payload building.
    pub fn tx_env(&self) -> &TempoTxEnv {
        self.tx_env.get_or_init(|| self.tx_env_slow())
    }

    /// Returns the cached [`TempoTxEnv`] if already prepared.
    pub(crate) fn cached_tx_env(&self) -> Option<&TempoTxEnv> {
        self.tx_env.get()
    }

    /// Attempts to cache a prepared [`TempoTxEnv`].
    pub(crate) fn cache_tx_env(&self, tx_env: TempoTxEnv) {
        let _ = self.tx_env.set(tx_env);
    }

    /// Returns a cloned [`TempoTxEnv`] for this transaction.
    ///
    /// This uses the cached value prepared by [`Self::tx_env`] when available,
    /// and computes it on-demand otherwise.
    pub fn clone_tx_env(&self) -> TempoTxEnv {
        self.tx_env().clone()
    }

    /// Returns the transaction environment consumed by the EVM2 block executor.
    ///
    /// The recovered transaction is borrowed because execution consumes this wrapper
    /// synchronously, avoiding a clone of the original transaction envelope.
    pub fn executable(&self) -> (Recovered<TempoTxEnv>, &Recovered<TempoTxEnvelope>) {
        (
            Recovered::new_unchecked(self.clone_tx_env(), self.sender()),
            self.inner(),
        )
    }

    /// Returns a [`WithTxEnv`] wrapper by cloning the cached [`TempoTxEnv`] and
    /// recovered transaction.
    ///
    /// This avoids cloning the full pooled transaction when the caller only
    /// needs an owned executable transaction.
    pub fn clone_into_with_tx_env(
        &self,
    ) -> WithTxEnv<Recovered<TempoTxEnv>, Recovered<TempoTxEnvelope>> {
        WithTxEnv {
            tx_env: Recovered::new_unchecked(self.clone_tx_env(), self.sender()),
            tx: Arc::new(self.inner.transaction.clone()),
        }
    }

    /// Returns a [`WithTxEnv`] wrapper containing the cached [`TempoTxEnv`].
    ///
    /// If the [`TempoTxEnv`] was pre-computed via [`Self::tx_env`], the cached
    /// value is used. Otherwise, it is computed on-demand.
    pub fn into_with_tx_env(
        mut self,
    ) -> WithTxEnv<Recovered<TempoTxEnv>, Recovered<TempoTxEnvelope>> {
        let signer = self.sender();
        let tx_env = self.tx_env.take().unwrap_or_else(|| self.tx_env_slow());
        WithTxEnv {
            tx_env: Recovered::new_unchecked(tx_env, signer),
            tx: Arc::new(self.inner.transaction),
        }
    }

    /// Sets the keychain key expiry timestamp for this transaction.
    ///
    /// Called during validation when we read the AuthorizedKey from state.
    /// Pass `Some(expiry)` for keys with finite expiry, `None` for non-keychain txs
    /// or keys that never expire.
    pub fn set_key_expiry(&self, expiry: Option<u64>) {
        let _ = self.key_expiry.set(expiry);
    }

    /// Returns the keychain key expiry timestamp, if set during validation.
    ///
    /// Returns `Some(expiry)` for keychain transactions with finite expiry.
    /// Returns `None` if not a keychain tx, key never expires, or not yet validated.
    pub fn key_expiry(&self) -> Option<u64> {
        self.key_expiry.get().copied().flatten()
    }

    /// Returns whether the transaction or its signing key expires by `cutoff`.
    pub fn is_expired_by(&self, cutoff: u64) -> bool {
        [self.inner().valid_before(), self.key_expiry()]
            .into_iter()
            .flatten()
            .min()
            .is_some_and(|expiry| expiry <= cutoff)
    }

    /// Returns whether the transaction can be included in a block with `timestamp`: its
    /// `valid_after` has been reached and neither its `valid_before` nor its signing key has
    /// expired.
    ///
    /// Unlike [`Self::is_expired_by`], this also rejects transactions that are not valid yet, so
    /// it must not drive eviction.
    pub(crate) fn is_includable_at(&self, timestamp: u64) -> bool {
        self.inner().ensure_valid_after(timestamp).is_ok() && !self.is_expired_by(timestamp)
    }

    /// Caches the effective fee token determined during transaction validation.
    ///
    /// The validator sets this after EVM validation resolves the token from the
    /// transaction's explicit `fee_token` field or from fee-manager state. Pool
    /// maintenance code should not call this directly.
    pub fn set_resolved_fee_token(&self, fee_token: ResolvedFeeToken) {
        let _ = self.resolved_fee_token.set(fee_token);
    }

    /// Clones this transaction while discarding validation-derived caches.
    ///
    /// Revalidation must not reuse cached state such as the resolved fee token and key expiry
    /// from a previous canonical state. Transaction-intrinsic caches are retained.
    pub(crate) fn with_discarded_caches(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            fee_token_cost: self.fee_token_cost,
            is_payment_v2: self.is_payment_v2,
            is_payment_v3: self.is_payment_v3,
            expiring_nonce_hash: self.expiring_nonce_hash,
            nonce_key_slot: self.nonce_key_slot.clone(),
            expiring_nonce_slot: self.expiring_nonce_slot.clone(),
            tx_env: self.tx_env.clone(),
            key_authorization_target_subject: self.key_authorization_target_subject.clone(),
            // Discard state-dependent caches before revalidation.
            fee_balance_slot: OnceLock::new(),
            key_expiry: OnceLock::new(),
            resolved_fee_token: OnceLock::new(),
            key_authorization_signer_subject: OnceLock::new(),
        }
    }

    /// Returns the fee token cached during transaction validation, if available.
    ///
    /// This is `None` for transactions that have not completed validation through
    /// the pool validator. Prefer [`Self::effective_fee_token`] in maintenance code
    /// that needs the token a transaction will actually use to pay fees.
    pub fn resolved_fee_token(&self) -> Option<Address> {
        self.resolved_fee_token.get().map(|token| token.address())
    }

    /// Returns whether validation took the fee token from the ordered fallback list.
    ///
    /// Only such tokens can change when the fee payer's fallback-token balances change. This is
    /// `false` for transactions that have not completed validation.
    pub fn is_fallback_fee_token(&self) -> bool {
        self.resolved_fee_token
            .get()
            .is_some_and(|token| token.is_fallback())
    }

    /// Returns the effective fee token for pool maintenance and accounting.
    ///
    /// This prefers the token cached by validation, then falls back to the raw
    /// transaction `fee_token` field, and finally to [`DEFAULT_FEE_TOKEN`]. This
    /// fallback covers non-AA transactions and AA transactions without an explicit
    /// fee token. Use this when checking liquidity, token pause state, balances, or
    /// transfer policies. Use the raw `fee_token` field only when the code
    /// specifically needs to know whether the transaction explicitly supplied a token.
    pub fn effective_fee_token(&self) -> Address {
        self.resolved_fee_token()
            .unwrap_or_else(|| self.inner().fee_token().unwrap_or(DEFAULT_FEE_TOKEN))
    }

    /// Returns the `(fee_token, balance_slot)` pair for this transaction's fee payer,
    /// lazily computed and cached on first access.
    pub fn fee_balance_slot(&self) -> Option<(Address, U256)> {
        *self.fee_balance_slot.get_or_init(|| {
            let fee_token = self
                .resolved_fee_token()
                .unwrap_or_else(|| self.inner().fee_token().unwrap_or(DEFAULT_FEE_TOKEN));
            let fee_payer = self.fee_payer().ok()?;
            let slot = TIP20Token::from_address_unchecked(fee_token).balances[fee_payer].slot();
            Some((fee_token, slot))
        })
    }

    /// Returns true when the transaction fee is paid by the transaction sender.
    ///
    /// Invalid fee payer recovery is treated as sender-paid so maintenance never skips a
    /// conservative sender-scoped invalidation for malformed pooled state.
    pub(crate) fn is_sender_paid_fee(&self) -> bool {
        let sender = self.sender();
        self.fee_payer()
            .map_or(true, |fee_payer| fee_payer == sender)
    }

    /// Returns the sender-scoped expiring nonce hash for AA transactions.
    ///
    /// Expiring nonce transactions use the precomputed value from construction;
    /// other AA transactions compute on demand to preserve the helper's existing behavior.
    pub fn expiring_nonce_hash(&self) -> Option<B256> {
        if let Some(hash) = self.expiring_nonce_hash {
            return Some(hash);
        }

        let aa_tx = self.inner().as_aa()?;
        Some(aa_tx.expiring_nonce_hash(self.sender()))
    }

    /// Returns the precomputed hash for transactions already classified as expiring nonce.
    pub(crate) fn precomputed_expiring_nonce_hash(&self) -> B256 {
        self.expiring_nonce_hash
            .expect("expiring nonce hash must be precomputed")
    }

    /// Returns the cached `expiring_nonce_seen` storage slot for this transaction.
    pub fn expiring_nonce_slot(&self) -> Option<U256> {
        *self.expiring_nonce_slot.get_or_init(|| {
            let hash = self.expiring_nonce_hash()?;
            Some(NonceManager::new().expiring_nonce_seen[hash].slot())
        })
    }

    /// Warms the global keccak cache with storage slot hashes that will be accessed
    /// during payment execution after pool validation.
    ///
    /// Fee-path slots like `balances[fee_payer]`, `user_reward_info[fee_payer]`,
    /// `user_tokens[fee_payer]`, and `expiring_nonce_seen[hash]` are already cached from
    /// EVM validation. `validator_tokens[beneficiary]` depends on the block producer,
    /// which is unknown at validation time.
    ///
    /// See `warm_payment_keccak_slots` for the exact set of slots this warms.
    pub fn precalculate_keccak_slots(&self) {
        if !self.is_payment_v3 {
            return;
        }

        let sender = self.sender();
        warm_payment_keccak_slots(
            self.inner().calls().map(|(_kind, input)| input.as_ref()),
            sender,
            self.fee_payer().unwrap_or(sender),
            |_slot| {},
        );
    }

    /// The `key_id` of this transaction's inline grant of a configurable-account delegate, or
    /// `None` without such a grant.
    ///
    /// The grant is valid only while that account's code matches its configuration commitment.
    /// Registration installs the account marker in the same write and the commitment never
    /// returns to zero, so a change to its code alone requires revalidation.
    pub(crate) fn configurable_grant_target(&self) -> Option<Address> {
        let authorization = self.inner().as_aa()?.tx().key_authorization.as_ref()?;
        (authorization.key_type == SignatureType::ConfigurableAccount)
            .then_some(authorization.key_id)
    }

    /// Whether any account in `accounts` is an authority of this transaction: the sender (unless
    /// an access key signs for it), the key authorization signer, a separate fee payer, the access
    /// key, or the key ID a primitive inline key authorization grants (TIP-1111: a migrated key ID
    /// only takes ConfigurableAccount grants, so its first commitment invalidates the grant).
    pub(crate) fn has_authority_in(&self, accounts: &AddressSet) -> bool {
        let [sender, authorities @ ..] = self.authorities();
        let signed_by_access_key = self
            .inner()
            .as_aa()
            .is_some_and(|tx| tx.signature().is_keychain());
        sender
            .filter(|_| !signed_by_access_key)
            .into_iter()
            .chain(authorities.into_iter().flatten())
            .chain(self.primitive_granted_key())
            .any(|authority| accounts.contains(&authority))
    }

    /// The accounts whose state changes can invalidate this transaction and that signed it or
    /// chose to back it: the sender, the key authorization signer, a separate fee payer and the
    /// access key, in that order. The same account can appear in more than one role.
    pub(crate) fn authorities(&self) -> [Option<Address>; 4] {
        let sender = Some(*self.sender_ref());
        let Some(tx) = self.inner().as_aa() else {
            return [sender, None, None, None];
        };
        // Recovery fails only for a transaction that validation already rejects.
        let grant_signer = tx
            .tx()
            .key_authorization
            .as_ref()
            .and_then(|authorization| authorization.authorizing_account().ok());
        let fee_payer = tx
            .tx()
            .fee_payer_signature
            .and_then(|_| self.fee_payer().ok());
        let access_key = self.keychain_subject().map(|subject| subject.key_id);
        [sender, grant_signer, fee_payer, access_key]
    }

    /// The key ID a primitive inline key authorization grants, or `None` without one.
    ///
    /// Its state can invalidate the grant (TIP-1111), but only the grantor signs the grant, so
    /// it is not one of [`Self::authorities`] and doesn't count toward per-authority limits.
    pub(crate) fn primitive_granted_key(&self) -> Option<Address> {
        self.inner()
            .as_aa()?
            .tx()
            .key_authorization
            .as_ref()
            .filter(|authorization| authorization.key_type != SignatureType::ConfigurableAccount)
            .map(|authorization| authorization.key_id)
    }
}

/// Computes, and thereby warms the global keccak cache with, the storage slots a payment
/// transaction's `calls` will touch during execution.
///
/// Per TIP-20 payment call this warms `balances[to]` (plus `balances[from]` for the
/// `transferFrom` variants), `receive_policies[to]` in the TIP-403 registry together with
/// its second-level hash, and `allowances[from][sender]` for the `transferFrom` variants.
/// `balances[fee_payer]`, which the fee path has already warmed, is skipped.
///
/// Calls are classified by selector and exact ABI-encoded length via [`PaymentSlots`], so
/// non-payment calldata is skipped without decoding. All nine payment calls have fully
/// static parameters, so their addresses are read straight from the ABI head.
///
/// `warmed` observes every computed slot; production passes a no-op and the transaction-pool
/// tests use it to assert the warmed set.
fn warm_payment_keccak_slots<'a>(
    calls: impl Iterator<Item = &'a [u8]>,
    sender: Address,
    fee_payer: Address,
    mut warmed: impl FnMut(U256),
) {
    // For payment transactions, warm sender + recipient balance and allowance slots.
    if fee_payer != sender {
        warmed(sender.mapping_slot(tip20_slots::BALANCES));
    }
    for input in calls {
        let Some(payment) = PaymentSlots::classify(input) else {
            continue;
        };

        for &addr in payment.addresses() {
            if addr != fee_payer {
                warmed(addr.mapping_slot(tip20_slots::BALANCES));
            }
        }
        if let Some(addr) = payment.to() {
            let slot = addr.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES);
            warmed(slot);
            warmed(keccak256(slot.to_be_bytes::<32>()).into());
        }

        // Allowance slots for transferFrom variants: allowances[from][sender]
        if let Some(from) = payment.from() {
            let owner_slot = from.mapping_slot(tip20_slots::ALLOWANCES);
            warmed(owner_slot);
            warmed(sender.mapping_slot(owner_slot));
        }
    }
}

/// Tempo-specific transaction pool rejection reasons.
///
/// These errors can be returned by RPC after transaction submission when the
/// transaction pool rejects a transaction. Variant docs describe when each
/// rejection is thrown.
#[derive(Debug, Error)]
pub enum TempoPoolTransactionError {
    /// A non-payment transaction no longer fits in the block's general gas lane.
    ///
    /// Thrown by the payload builder after the transaction is already in the pool,
    /// when adding it would exceed the configured non-payment gas limit for the block.
    #[error(
        "Transaction exceeds non payment gas limit, please see https://docs.tempo.xyz/errors/tx/ExceedsNonPaymentLimit for more"
    )]
    ExceedsNonPaymentLimit,

    /// Thrown by the payload builder after the transaction is already in the pool, when adding it
    /// would take the block past its SLH-DSA signature verification limit (TIP-1190).
    #[error("Transaction exceeds the block's SLH-DSA verification limit")]
    ExceedsBlockSlhDsaLimit,

    /// Canonical updates kept changing the pool while the transaction validated.
    ///
    /// Thrown during pool admission when a canonical update landed during every validation
    /// attempt, so none validated the transaction against the state the pool is maintained
    /// for. The transaction may be valid and can be submitted again.
    #[error("Chain state changed during every validation attempt, please resubmit")]
    StateChangedDuringValidation,

    /// An AA transaction's `valid_before` is too close to the current pool tip.
    ///
    /// Thrown during pool admission when `valid_before` is less than or equal to
    /// the latest tip timestamp plus the pool's propagation buffer.
    #[error(transparent)]
    InvalidValidBefore(#[from] InvalidValidBefore),

    /// An AA transaction's `valid_after` is too far in the future.
    ///
    /// Thrown during pool admission when `valid_after` exceeds the wall-clock time
    /// plus the pool's configured future-validity window.
    #[error(transparent)]
    InvalidValidAfter(#[from] InvalidValidAfter),

    /// A pool-only keychain authorization limit failed.
    ///
    /// Thrown during AA field-limit validation for key authorizations whose call
    /// scopes, selector rules, or selector recipients exceed pool DoS limits. The
    /// static string identifies the specific exceeded limit.
    #[error(
        "Keychain signature validation failed: {0}, please see https://docs.tempo.xyz/errors/tx/Keychain for more"
    )]
    Keychain(&'static str),

    /// A pool transaction attempted to use the subblock nonce-key prefix.
    ///
    /// Thrown after validation when a transaction has a non-zero nonce key whose
    /// prefix is reserved for validator subblock transactions, which are
    /// not accepted from the public pool.
    #[error("Tempo Transaction with subblock nonce key prefix aren't supported in the pool")]
    SubblockNonceKey,

    /// An AA transaction has too many Tempo authorizations.
    ///
    /// Thrown during pool admission when the AA transaction's authorization list
    /// exceeds the validator's configured maximum.
    #[error(
        "Too many authorizations in AA transaction: {count} exceeds maximum allowed {max_allowed}"
    )]
    TooManyAuthorizations {
        /// The number of authorizations in the transaction.
        count: usize,
        /// The maximum number of authorizations accepted by the pool.
        max_allowed: usize,
    },

    /// An AA transaction contains too many calls.
    ///
    /// Thrown during AA field-limit validation when `calls.len()` exceeds the
    /// pool's hard cap.
    #[error("Too many calls in AA transaction: {count} exceeds maximum allowed {max_allowed}")]
    TooManyCalls {
        /// The number of calls in the transaction.
        count: usize,
        /// The maximum number of calls accepted by the pool.
        max_allowed: usize,
    },

    /// An AA call input is larger than the pool accepts.
    ///
    /// Thrown during AA field-limit validation for the first call whose input
    /// data exceeds the per-call byte limit.
    #[error(
        "Call input size {size} exceeds maximum allowed {max_allowed} bytes (call index: {call_index})"
    )]
    CallInputTooLarge {
        /// Index of the rejected call in the AA transaction.
        call_index: usize,
        /// Input byte length for the rejected call.
        size: usize,
        /// The maximum input byte length accepted by the pool.
        max_allowed: usize,
    },

    /// An AA transaction carries a WebAuthn signature longer than RLP decoding accepts.
    ///
    /// Thrown during AA field-limit validation. Decoded transactions never hit this; it rejects
    /// transactions built in memory that peers could not decode.
    #[error("WebAuthn signature size {size} exceeds maximum allowed {max_allowed} bytes")]
    WebAuthnSignatureTooLarge {
        /// Byte length of the signature after its type identifier.
        size: usize,
        /// The maximum byte length RLP decoding accepts.
        max_allowed: usize,
    },

    /// An AA transaction access list contains too many accounts.
    ///
    /// Thrown during AA field-limit validation when the number of access-list
    /// entries exceeds the pool's hard cap.
    #[error("Too many access list accounts: {count} exceeds maximum allowed {max_allowed}")]
    TooManyAccessListAccounts {
        /// The number of access-list entries in the transaction.
        count: usize,
        /// The maximum number of access-list entries accepted by the pool.
        max_allowed: usize,
    },

    /// An AA access-list entry contains too many storage keys.
    ///
    /// Thrown during AA field-limit validation for the first access-list entry
    /// whose storage-key count exceeds the per-account cap.
    #[error(
        "Too many storage keys in access list entry {account_index}: {count} exceeds maximum allowed {max_allowed}"
    )]
    TooManyStorageKeysPerAccount {
        /// Index of the rejected access-list entry.
        account_index: usize,
        /// The number of storage keys on the rejected entry.
        count: usize,
        /// The maximum number of storage keys accepted per access-list entry.
        max_allowed: usize,
    },

    /// An AA transaction access list contains too many storage keys in total.
    ///
    /// Thrown during AA field-limit validation when the sum of storage keys across
    /// all access-list entries exceeds the pool's total cap.
    #[error(
        "Too many total storage keys in access list: {count} exceeds maximum allowed {max_allowed}"
    )]
    TooManyTotalStorageKeys {
        /// Total number of storage keys across all access-list entries.
        count: usize,
        /// The maximum total number of storage keys accepted by the pool.
        max_allowed: usize,
    },

    /// A key authorization contains too many token limits.
    ///
    /// Thrown during AA field-limit validation when `key_authorization.limits`
    /// exceeds the pool's hard cap.
    #[error(
        "Too many token limits in key authorization: {count} exceeds maximum allowed {max_allowed}"
    )]
    TooManyTokenLimits {
        /// The number of token limits in the key authorization.
        count: usize,
        /// The maximum number of token limits accepted by the pool.
        max_allowed: usize,
    },

    /// The access key used by a keychain transaction expires too soon.
    ///
    /// Thrown after EVM validation when the effective access-key expiry is less
    /// than or equal to the latest tip timestamp plus the pool's propagation buffer,
    /// or to the transaction's `valid_after`.
    #[error("Access key expired: expiry {expiry} <= min allowed {min_allowed}")]
    AccessKeyExpired {
        /// The effective access-key expiry timestamp returned by EVM validation.
        expiry: u64,
        /// The minimum expiry timestamp accepted by the pool.
        min_allowed: u64,
    },

    /// A key authorization expiry is too close to the current pool tip.
    ///
    /// This variant is not currently thrown on the active validation path;
    /// key expiry returned by EVM validation is reported as [`Self::AccessKeyExpired`].
    #[error("KeyAuthorization expired: expiry {expiry} <= min allowed {min_allowed}")]
    KeyAuthorizationExpired {
        /// The key authorization expiry timestamp.
        expiry: u64,
        /// The minimum expiry timestamp accepted by the pool.
        min_allowed: u64,
    },

    /// A transaction matched a configured address check.
    ///
    /// Thrown during pool admission when an address of the transaction (sender, fee payer, call
    /// target, authorization delegate or authority, or access list entry) appears in the node's
    /// configured address filter.
    #[error("Transaction address check failed for {address}")]
    AddressCheck {
        /// The address that matched the configured filter.
        address: Address,
    },

    /// A fallback-fee transaction would infer its fee token from a TIP-20 that isn't created yet.
    #[error("Fee token would be inferred from TIP-20 {token}, which isn't created yet")]
    UncreatedTip20 {
        /// The uncreated TIP-20.
        token: Address,
    },

    /// A Tempo EVM validation error returned by the transaction pool.
    ///
    /// Thrown when an EVM2 handler rejects the transaction with an error that is
    /// not mapped to a standard reth pool error. Tempo-specific validation errors
    /// are stored as [`HandlerError::External`].
    #[error(transparent)]
    Evm(HandlerError),
}

impl PoolTransactionError for TempoPoolTransactionError {
    fn is_bad_transaction(&self) -> bool {
        match self {
            Self::Evm(err) => err.external_ref::<TempoInvalidTransaction>().map_or(
                matches!(
                    err,
                    HandlerError::InvalidChainId { .. }
                        | HandlerError::MissingChainId
                        | HandlerError::NonceOverflow
                        | HandlerError::TxGasLimitGreaterThanCap { .. }
                        | HandlerError::CreateInitCodeSizeLimit { .. }
                        | HandlerError::EmptyAuthorizationList
                        | HandlerError::EmptyBlobs
                        | HandlerError::TooManyBlobs { .. }
                        | HandlerError::BlobVersionNotSupported
                        | HandlerError::PriorityFeeGreaterThanMaxFee
                        | HandlerError::UnsupportedTransactionType(_)
                        | HandlerError::WrongTransactionType { .. }
                ),
                TempoInvalidTransaction::is_bad_transaction,
            ),
            Self::ExceedsNonPaymentLimit
            | Self::ExceedsBlockSlhDsaLimit
            | Self::StateChangedDuringValidation
            | Self::InvalidValidBefore(_)
            | Self::InvalidValidAfter(_)
            | Self::AccessKeyExpired { .. }
            | Self::KeyAuthorizationExpired { .. }
            | Self::AddressCheck { .. }
            | Self::UncreatedTip20 { .. }
            // The limit is this node's `--txpool.max-tempo-authorizations`, which peers may set
            // differently.
            | Self::TooManyAuthorizations { .. }
            | Self::Keychain(_) => false,
            Self::SubblockNonceKey
            | Self::TooManyCalls { .. }
            | Self::CallInputTooLarge { .. }
            | Self::WebAuthnSignatureTooLarge { .. }
            | Self::TooManyAccessListAccounts { .. }
            | Self::TooManyStorageKeysPerAccount { .. }
            | Self::TooManyTotalStorageKeys { .. }
            | Self::TooManyTokenLimits { .. } => true,
        }
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Whether a decoded transaction, such as one received from a peer, is an SLH-DSA-signed Tempo
/// transaction too large to recover.
///
/// Reth scores a failed recovery against the sending peer, so other oversized transactions are
/// recovered and left to the validator's `OversizedData` rejection, which carries no peer penalty. No honest peer
/// relays an oversized SLH-DSA transaction: every node accepting SLH-DSA enforces this limit.
fn refuses_recovery(transaction: &TempoTxEnvelope) -> bool {
    transaction.as_aa().is_some_and(|aa| {
        transaction.encode_2718_len() > MAX_AA_TX_ENCODED_BYTES
            && aa.slh_dsa_verification_count() > 0
    })
}

impl InMemorySize for TempoPooledTransaction {
    fn size(&self) -> usize {
        self.inner.size()
    }
}

impl Typed2718 for TempoPooledTransaction {
    fn ty(&self) -> u8 {
        self.inner.transaction.ty()
    }
}

impl Encodable2718 for TempoPooledTransaction {
    fn type_flag(&self) -> Option<u8> {
        self.inner.transaction.type_flag()
    }

    fn encode_2718_len(&self) -> usize {
        self.inner.transaction.encode_2718_len()
    }

    fn encode_2718(&self, out: &mut dyn bytes::BufMut) {
        self.inner.transaction.encode_2718(out)
    }
}

impl PoolTransaction for TempoPooledTransaction {
    type TryFromConsensusError = Infallible;
    type Consensus = TempoTxEnvelope;
    type Pooled = TempoTxEnvelope;

    fn clone_into_consensus(&self) -> Recovered<Self::Consensus> {
        self.inner.transaction.clone()
    }

    fn consensus_ref(&self) -> Recovered<&Self::Consensus> {
        self.inner.transaction.as_recovered_ref()
    }

    fn into_consensus(self) -> Recovered<Self::Consensus> {
        self.inner.transaction
    }

    fn from_pooled(tx: Recovered<Self::Pooled>) -> Self {
        Self::new(tx)
    }

    fn try_recover(pooled: Self::Pooled) -> Result<Self, Self::Pooled> {
        if refuses_recovery(&pooled) {
            return Err(pooled);
        }
        match pooled.recover_signer() {
            Ok(signer) => Ok(Self::from_pooled(Recovered::new_unchecked(pooled, signer))),
            Err(_) => Err(pooled),
        }
    }

    fn try_recover_with_cache(
        pooled: Self::Pooled,
        cache: &SenderRecoveryCache,
    ) -> Result<Self, Self::Pooled> {
        if refuses_recovery(&pooled) {
            return Err(pooled);
        }
        match cache.recover(&pooled) {
            Ok(signer) => Ok(Self::from_pooled(Recovered::new_unchecked(pooled, signer))),
            Err(_) => Err(pooled),
        }
    }

    fn recover_raw_transaction(data: &[u8]) -> Result<Self, RawPoolTransactionError> {
        Self::from_raw_transaction(data, None)
    }

    fn recover_raw_transaction_with_cache(
        data: &[u8],
        cache: &SenderRecoveryCache,
    ) -> Result<Self, RawPoolTransactionError> {
        Self::from_raw_transaction(data, Some(cache))
    }

    fn hash(&self) -> &TxHash {
        self.inner.transaction.tx_hash()
    }

    fn sender(&self) -> Address {
        self.inner.transaction.signer()
    }

    fn sender_ref(&self) -> &Address {
        self.inner.transaction.signer_ref()
    }

    fn cost(&self) -> &U256 {
        &U256::ZERO
    }

    fn encoded_length(&self) -> usize {
        self.inner.encoded_length
    }

    fn requires_nonce_check(&self) -> bool {
        self.inner.transaction().as_aa().is_none_or(|tx| {
            // for AA transaction with a custom nonce key we can skip the nonce validation
            tx.tx().nonce_key.is_zero()
        })
    }

    fn requires_nonce_bound_check(&self) -> bool {
        // Expiring nonces are discriminators, not incrementing counters. Fork-specific
        // restrictions on their values are enforced by Tempo's EVM validation.
        !self.is_expiring_nonce()
    }
}

impl alloy_consensus::Transaction for TempoPooledTransaction {
    fn chain_id(&self) -> Option<u64> {
        self.inner.chain_id()
    }

    fn nonce(&self) -> u64 {
        self.inner.nonce()
    }

    fn gas_limit(&self) -> u64 {
        self.inner.gas_limit()
    }

    fn gas_price(&self) -> Option<u128> {
        self.inner.gas_price()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.inner.max_fee_per_gas()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.inner.max_priority_fee_per_gas()
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.inner.max_fee_per_blob_gas()
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.inner.priority_fee_or_price()
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.inner.effective_gas_price(base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        self.inner.is_dynamic_fee()
    }

    fn kind(&self) -> TxKind {
        self.inner.kind()
    }

    fn is_create(&self) -> bool {
        self.inner.is_create()
    }

    fn value(&self) -> U256 {
        self.inner.value()
    }

    fn input(&self) -> &Bytes {
        self.inner.input()
    }

    fn access_list(&self) -> Option<&AccessList> {
        self.inner.access_list()
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.inner.blob_versioned_hashes()
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.inner.authorization_list()
    }
}

impl EthPoolTransaction for TempoPooledTransaction {
    fn take_blob(&mut self) -> EthBlobTransactionSidecar {
        EthBlobTransactionSidecar::None
    }

    fn try_into_pooled_eip4844(
        self,
        _sidecar: Arc<BlobTransactionSidecarVariant>,
    ) -> Option<Recovered<Self::Pooled>> {
        None
    }

    fn try_from_eip4844(
        _tx: Recovered<Self::Consensus>,
        _sidecar: BlobTransactionSidecarVariant,
    ) -> Option<Self> {
        None
    }

    fn validate_blob(
        &self,
        _sidecar: &BlobTransactionSidecarVariant,
        _settings: &KzgSettings,
    ) -> Result<(), BlobTransactionValidationError> {
        Err(BlobTransactionValidationError::NotBlobTransaction(
            self.ty(),
        ))
    }
}

// ========================================
// Keychain invalidation types
// ========================================

/// Index of revoked keychain keys, keyed by account for efficient lookup.
///
/// Uses account as the primary key with a list of revoked key_ids,
/// avoiding the need to construct full keys during lookup.
#[derive(Debug, Clone, Default)]
pub struct RevokedKeys {
    /// Map from account to list of revoked key_ids.
    by_account: AddressMap<Vec<Address>>,
}

impl RevokedKeys {
    /// Creates a new empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a revoked key.
    pub fn insert(&mut self, account: Address, key_id: Address) {
        self.by_account.entry(account).or_default().push(key_id);
    }

    /// Returns true if the index is empty.
    pub fn is_empty(&self) -> bool {
        self.by_account.is_empty()
    }

    /// Returns the total number of revoked keys.
    pub fn len(&self) -> usize {
        self.by_account.values().map(Vec::len).sum()
    }

    /// Returns true if the given (account, key_id) combination is in the index.
    pub fn contains(&self, account: Address, key_id: Address) -> bool {
        self.by_account
            .get(&account)
            .is_some_and(|key_ids| key_ids.contains(&key_id))
    }
}

/// Index of spending limit updates, keyed by account for efficient lookup.
///
/// Uses account as the primary key with a list of (key_id, token) pairs,
/// avoiding the need to construct full keys during lookup.
#[derive(Debug, Clone, Default)]
pub struct SpendingLimitUpdates {
    /// Map from account to list of (key_id, token) pairs that had limit changes.
    /// `None` token acts as a wildcard matching any fee token for that key_id.
    by_account: AddressMap<Vec<(Address, Option<Address>)>>,
}

impl SpendingLimitUpdates {
    /// Creates a new empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a spending limit update. `None` token matches any fee token.
    pub fn insert(&mut self, account: Address, key_id: Address, token: Option<Address>) {
        self.by_account
            .entry(account)
            .or_default()
            .push((key_id, token));
    }

    /// Returns true if the index is empty.
    pub fn is_empty(&self) -> bool {
        self.by_account.is_empty()
    }

    /// Returns the total number of spending limit updates.
    pub fn len(&self) -> usize {
        self.by_account.values().map(Vec::len).sum()
    }

    /// Returns true if the given (account, key_id, token) combination is in the index.
    ///
    /// A `None` entry matches any token for that key_id. This is used for included
    /// block txs whose fee token could not be resolved without state access.
    pub fn contains(&self, account: Address, key_id: Address, token: Address) -> bool {
        self.by_account
            .get(&account)
            .is_some_and(|pairs: &Vec<(Address, Option<Address>)>| {
                pairs
                    .iter()
                    .any(|&(k, t)| k == key_id && t.is_none_or(|t| t == token))
            })
    }
}

/// Keychain identity extracted from a transaction.
///
/// Contains the account (user_address), key_id, and fee_token for matching against
/// revocation and spending limit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeychainSubject {
    /// The account that owns the keychain key (from `user_address` in the signature).
    pub account: Address,
    /// The key ID recovered from the keychain signature.
    pub key_id: Address,
    /// The fee token used by this transaction.
    pub fee_token: Address,
}

impl KeychainSubject {
    /// Returns true if this subject matches any of the revoked keys.
    ///
    /// Uses account-keyed index for O(1) account lookup, then linear scan over
    /// the typically small list of key_ids for that account.
    pub fn matches_revoked(&self, revoked_keys: &RevokedKeys) -> bool {
        revoked_keys.contains(self.account, self.key_id)
    }

    /// Returns true if this subject is affected by any of the spending limit updates.
    ///
    /// Uses account-keyed index for O(1) account lookup, then linear scan over
    /// the typically small list of (key_id, token) pairs for that account.
    pub fn matches_spending_limit_update(
        &self,
        spending_limit_updates: &SpendingLimitUpdates,
    ) -> bool {
        spending_limit_updates.contains(self.account, self.key_id, self.fee_token)
    }
}

/// Key-authorization witness identity extracted from an AA transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyAuthorizationWitnessSubject {
    /// The account whose key-authorization witness is carried or burned.
    pub account: Address,
    /// The TIP-1053 witness.
    pub witness: B256,
}

/// Target key identity extracted from an inline key authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyAuthorizationTargetSubject {
    /// The account that owns the target key.
    pub account: Address,
    /// The key being authorized.
    pub key_id: Address,
}

impl KeyAuthorizationTargetSubject {
    /// Returns true if this target key is affected by a key status update.
    pub fn matches_key_update(&self, key_updates: &RevokedKeys) -> bool {
        key_updates.contains(self.account, self.key_id)
    }
}

/// Returns an estimate of the memory held by the [`TempoTxEnv`] cached for `transaction`.
///
/// The env is a second copy of the transaction that shares only its calldata [`Bytes`] (AA call
/// inputs) with the envelope, so it is counted as the envelope minus that calldata. This is
/// derived from the envelope at construction because the env is filled lazily and the pools
/// subtract the same size they added on insert.
fn cached_tx_env_size(transaction: &TempoTxEnvelope) -> usize {
    let shared_calldata = match transaction {
        TempoTxEnvelope::AA(tx) => tx.tx().calls.iter().map(|call| call.input.len()).sum(),
        TempoTxEnvelope::Legacy(_)
        | TempoTxEnvelope::Eip2930(_)
        | TempoTxEnvelope::Eip1559(_)
        | TempoTxEnvelope::Eip7702(_) => transaction.input().len(),
    };
    transaction.size().saturating_sub(shared_calldata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TxBuilder;
    use alloy_consensus::TxEip1559;
    use alloy_eips::eip2930::AccessListItem;
    use alloy_primitives::{Address, Signature, TxKind, address};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_sol_types::SolCall;
    use proptest::prelude::*;
    use proptest_arbitrary_interop::arb_sized;
    use tempo_contracts::precompiles::ITIP20;
    use tempo_precompiles::{PATH_USD_ADDRESS, nonce::NonceManager};
    use tempo_primitives::{
        crypto::post_quantum_test_utils,
        transaction::{
            ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature,
            KeyAuthorization, KeychainSignature, PrimitiveSignature, SlhDsa128sSignature,
            TEMPO_EXPIRING_NONCE_KEY, TempoSignature, TempoTransaction, tempo_transaction::Call,
        },
    };
    use test_case::test_case;

    const TEMPO_TRANSACTION_ARBITRARY_SIZE: usize = 4096;

    fn large_access_list() -> AccessList {
        (0..64u8)
            .map(|i| AccessListItem {
                address: Address::with_last_byte(i),
                storage_keys: (0..32u8).map(B256::with_last_byte).collect(),
            })
            .collect::<Vec<_>>()
            .into()
    }

    fn configurable_account_signature(
        owners: u8,
        approvals: usize,
    ) -> ConfigurableAccountSignature {
        let config = ConfigurableAccountConfig {
            salt: B256::with_last_byte(1),
            version: 0,
            threshold: 1,
            owners: (1..=owners)
                .map(|owner| ConfigurableAccountOwner {
                    owner: Address::with_last_byte(owner),
                    weight: 1,
                })
                .collect(),
        };
        ConfigurableAccountSignature::try_new(
            Address::with_last_byte(0xaa),
            config,
            vec![PrimitiveSignature::Secp256k1(Signature::test_signature()); approvals],
        )
        .unwrap()
    }

    /// Re-signs the body of a pooled AA transaction with `signature`.
    fn resign_aa(
        pooled: &TempoPooledTransaction,
        signature: TempoSignature,
    ) -> TempoPooledTransaction {
        let body = pooled.inner().inner().as_aa().unwrap().tx().clone();
        let envelope = TempoTxEnvelope::from(body.into_signed(signature));
        TempoPooledTransaction::new(Recovered::new_unchecked(envelope, pooled.sender()))
    }

    /// Heap counted on top of the envelope size.
    fn cached_env_overhead(pooled: &TempoPooledTransaction) -> usize {
        pooled.size() - pooled.inner().inner().size()
    }

    fn eip1559_pooled(access_list: AccessList, input: Bytes) -> TempoPooledTransaction {
        let tx = TxEip1559 {
            to: TxKind::Call(Address::with_last_byte(2)),
            gas_limit: 21000,
            access_list,
            input,
            ..Default::default()
        };
        let envelope = TempoTxEnvelope::Eip1559(alloy_consensus::Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::ZERO,
        ));
        TempoPooledTransaction::new(Recovered::new_unchecked(
            envelope,
            Address::with_last_byte(1),
        ))
    }

    fn signed_aa_envelope(tx: TempoTransaction) -> (TempoTxEnvelope, Address) {
        let signer = PrivateKeySigner::from_bytes(&B256::with_last_byte(1)).unwrap();
        let signature = signer
            .sign_hash_sync(&tx.signature_hash())
            .expect("signing failed");
        let signed = tx.into_signed(signature.into());
        (signed.into(), signer.address())
    }

    fn raw_pooled_transaction(
        mut tx: TempoTransaction,
    ) -> (TempoPooledTransaction, TempoTxEnvelope, Address, usize) {
        // Recovery verifies a configurable grant quorum, which arbitrary approvals never reach.
        tx.key_authorization
            .take_if(|auth| auth.signature().is_configurable_account());
        let (envelope, sender) = signed_aa_envelope(tx);
        let raw = envelope.encoded_2718();
        let encoded_length = raw.len();
        let pooled = <TempoPooledTransaction as PoolTransaction>::recover_raw_transaction(&raw)
            .expect("raw transaction recovery failed");
        (pooled, envelope, sender, encoded_length)
    }

    #[test]
    fn discarded_caches_preserve_transaction_intrinsic_values() {
        let transaction = TxBuilder::aa(Address::random())
            .nonce_key(U256::from(42))
            .build();
        let nonce_key_slot = transaction.nonce_key_slot();
        let _ = transaction.tx_env();
        transaction.set_key_expiry(Some(123));
        transaction.set_resolved_fee_token(ResolvedFeeToken::Selected(Address::random()));

        let fresh = transaction.with_discarded_caches();

        assert_eq!(fresh.nonce_key_slot(), nonce_key_slot);
        assert!(fresh.cached_tx_env().is_some());
        assert_eq!(fresh.key_expiry(), None);
        assert_eq!(fresh.resolved_fee_token(), None);
    }

    #[test]
    fn size_counts_cached_tx_env_access_list() {
        let eip1559 = eip1559_pooled(large_access_list(), Bytes::new());
        let envelope_size = eip1559.inner().inner().size();
        assert_eq!(eip1559.size(), 2 * envelope_size);

        let aa = TxBuilder::aa(Address::random())
            .access_list(large_access_list())
            .build();
        let envelope_size = aa.inner().inner().size();
        assert_eq!(aa.size(), 2 * envelope_size);
    }

    #[test]
    fn size_counts_configurable_account_signature_heap() {
        let minimal = TxBuilder::aa(Address::random()).build();
        let overhead =
            |signature: TempoSignature| cached_env_overhead(&resign_aa(&minimal, signature));
        let small = configurable_account_signature(1, 1);
        let large = configurable_account_signature(5, 3);
        // Extra owners and approvals are owned vectors that the env copies.
        let extra_heap =
            4 * size_of::<ConfigurableAccountOwner>() + 2 * size_of::<PrimitiveSignature>();

        let configurable = |signature: &ConfigurableAccountSignature| {
            overhead(TempoSignature::ConfigurableAccount(signature.clone()))
        };
        assert!(configurable(&large) >= configurable(&small) + extra_heap);

        let keychain = |signature: &ConfigurableAccountSignature| {
            overhead(TempoSignature::Keychain(KeychainSignature::new(
                Address::random(),
                signature.clone(),
            )))
        };
        assert!(keychain(&large) >= keychain(&small) + extra_heap);
    }

    #[test_case(eip1559_pooled(large_access_list(), Bytes::from(vec![1u8; 1024])))]
    #[test_case(TxBuilder::aa(Address::random()).access_list(large_access_list()).build())]
    fn size_is_stable_across_tx_env_caching(transaction: TempoPooledTransaction) {
        let size = transaction.size();
        assert!(transaction.cached_tx_env().is_none());
        let _ = transaction.tx_env();
        assert!(transaction.cached_tx_env().is_some());
        assert_eq!(transaction.size(), size);
        assert_eq!(transaction.with_discarded_caches().size(), size);
    }

    #[test]
    fn size_does_not_double_count_shared_calldata() {
        let input = Bytes::from(vec![7u8; 100_000]);
        let eip1559 = eip1559_pooled(AccessList::default(), input.clone());
        let envelope_size = eip1559.inner().inner().size();
        assert_eq!(eip1559.size(), 2 * envelope_size - input.len());
        // The env holds the same buffer as the envelope, which is why it is not counted.
        let env_input = &eip1559.tx_env().as_eip1559().unwrap().input;
        assert_eq!(env_input.as_ptr(), eip1559.input().as_ptr());

        let aa = TxBuilder::aa(Address::random())
            .calls(vec![
                Call::new(Address::random(), input.clone()),
                Call::new(Address::random(), input),
            ])
            .build();
        let envelope_size = aa.inner().inner().size();
        assert_eq!(aa.size(), 2 * envelope_size - 2 * 100_000);
        let calls = &aa.tx_env().as_aa().unwrap().inner().tx().calls;
        let envelope_calls = &aa.inner().inner().as_aa().unwrap().tx().calls;
        for (call, envelope_call) in calls.iter().zip(envelope_calls) {
            assert_eq!(call.input.as_ptr(), envelope_call.input.as_ptr());
        }
    }

    #[test]
    fn test_payment_classification_positive() {
        // Test that TIP20 address prefix with valid calldata is classified as payment
        let calldata = ITIP20::transferCall {
            to: Address::random(),
            amount: U256::random(),
        }
        .abi_encode();

        let tx = TxEip1559 {
            to: TxKind::Call(PATH_USD_ADDRESS),
            gas_limit: 21000,
            input: Bytes::from(calldata),
            ..Default::default()
        };

        let envelope = TempoTxEnvelope::Eip1559(alloy_consensus::Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::ZERO,
        ));

        let recovered = Recovered::new_unchecked(envelope, Address::with_last_byte(1));

        let pooled_tx = TempoPooledTransaction::new(recovered);
        assert!(pooled_tx.is_payment_v2());
    }

    #[test]
    fn test_payment_classification_tip20_prefix_without_valid_calldata() {
        // TIP20 prefix but no valid calldata should NOT be classified as payment in the pool
        let payment_addr = address!("20c0000000000000000000000000000000000001");
        let tx = TxEip1559 {
            to: TxKind::Call(payment_addr),
            gas_limit: 21000,
            ..Default::default()
        };

        let envelope = TempoTxEnvelope::Eip1559(alloy_consensus::Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::ZERO,
        ));

        let recovered = Recovered::new_unchecked(envelope, Address::with_last_byte(1));

        let pooled_tx = TempoPooledTransaction::new(recovered);
        assert!(!pooled_tx.is_payment_v2());
    }

    #[test]
    fn test_payment_classification_negative() {
        // Test that non-TIP20 address is NOT classified as payment
        let non_payment_addr = Address::random();
        let pooled_tx = TxBuilder::eip1559(non_payment_addr)
            .gas_limit(21000)
            .build_eip1559();
        assert!(!pooled_tx.is_payment_v2());
    }

    #[test]
    fn test_fee_token_cost() {
        let sender = Address::random();
        let value = U256::from(1000);
        let tx = TxBuilder::aa(sender)
            .gas_limit(1_000_000)
            .value(value)
            .build();

        // fee_token_cost = cost - value = gas spending
        // gas spending = calc_gas_balance_spending(1_000_000, 20_000_000_000)
        //              = (1_000_000 * 20_000_000_000) / 1_000_000_000_000 = 20000
        let expected_fee_cost = U256::from(20000);
        assert_eq!(tx.fee_token_cost(), expected_fee_cost);
        assert_eq!(tx.fee_token_cost, expected_fee_cost);
        assert_eq!(tx.inner.cost, expected_fee_cost + value);
    }

    #[test]
    fn test_non_aa_transaction_helpers() {
        let tx = TxBuilder::eip1559(Address::random())
            .gas_limit(21000)
            .build_eip1559();

        // Non-AA transactions should return None/false for AA-specific helpers
        assert!(!tx.is_aa(), "Non-AA tx should not be AA");
        assert!(
            tx.nonce_key().is_none(),
            "Non-AA tx should have no nonce key"
        );
        assert!(
            tx.nonce_key_slot().is_none(),
            "Non-AA tx should have no nonce key slot"
        );
        assert!(!tx.is_aa_2d(), "Non-AA tx should not be AA 2D");
        assert_eq!(
            tx.lane_transaction_id().seq_id.nonce_key,
            U256::ZERO,
            "Non-AA tx should use the protocol nonce lane"
        );
    }

    #[test]
    fn test_aa_transaction_with_zero_nonce_key() {
        let sender = Address::random();
        let nonce = 5u64;
        let tx = TxBuilder::aa(sender).nonce(nonce).build();

        assert!(tx.is_aa(), "AA tx should be AA");
        assert_eq!(
            tx.nonce_key(),
            Some(U256::ZERO),
            "Should have nonce_key = 0"
        );
        assert!(!tx.is_aa_2d(), "AA tx with nonce_key=0 should NOT be 2D");

        // Check lane_transaction_id
        let aa_id = tx.lane_transaction_id();
        assert_eq!(aa_id.seq_id.address, sender);
        assert_eq!(aa_id.seq_id.nonce_key, U256::ZERO);
        assert_eq!(aa_id.nonce, nonce);
    }

    #[test]
    fn test_aa_transaction_with_nonzero_nonce_key() {
        let sender = Address::random();
        let nonce_key = U256::from(42);
        let nonce = 10u64;
        let tx = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .nonce(nonce)
            .build();

        assert!(tx.is_aa(), "AA tx should be AA");
        assert_eq!(
            tx.nonce_key(),
            Some(nonce_key),
            "Should have correct nonce_key"
        );
        assert!(tx.is_aa_2d(), "AA tx with nonce_key > 0 should be 2D");

        // Check lane_transaction_id
        let aa_id = tx.lane_transaction_id();
        assert_eq!(aa_id.seq_id.address, sender);
        assert_eq!(aa_id.seq_id.nonce_key, nonce_key);
        assert_eq!(aa_id.nonce, nonce);
    }

    #[test]
    fn test_nonce_key_slot_caching_for_2d_tx() {
        let sender = Address::random();
        let nonce_key = U256::from(123);
        let tx = TxBuilder::aa(sender).nonce_key(nonce_key).build();

        // Compute expected slot
        let expected_slot = NonceManager::new().nonces[sender][nonce_key].slot();

        // First call should compute and cache
        let slot1 = tx.nonce_key_slot();
        assert_eq!(slot1, Some(expected_slot));

        // Second call should return cached value (same result)
        let slot2 = tx.nonce_key_slot();
        assert_eq!(slot2, Some(expected_slot));
        assert_eq!(slot1, slot2);
    }

    #[test_case(TempoPoolTransactionError::ExceedsNonPaymentLimit => false)]
    #[test_case(TempoPoolTransactionError::ExceedsBlockSlhDsaLimit => false)]
    #[test_case(TempoPoolTransactionError::InvalidValidBefore(InvalidValidBefore { valid_before: 100, min_allowed: 200 }) => false)]
    #[test_case(TempoPoolTransactionError::InvalidValidAfter(InvalidValidAfter { valid_after: 200, max_allowed: 100 }) => false)]
    #[test_case(TempoPoolTransactionError::Keychain("test error") => false)]
    #[test_case(TempoPoolTransactionError::Evm(HandlerError::external(TempoInvalidTransaction::NonceManagerError("nonce error".to_string()))) => false)]
    #[test_case(TempoPoolTransactionError::Evm(HandlerError::external(TempoInvalidTransaction::FeeTokenNotTip20 { address: Address::repeat_byte(0x20) })) => false)]
    #[test_case(TempoPoolTransactionError::Evm(HandlerError::external(TempoInvalidTransaction::FeeTokenNotUsdCurrency { address: Address::repeat_byte(0x20), currency: "EUR".to_string() })) => false)]
    #[test_case(TempoPoolTransactionError::Evm(HandlerError::external(TempoInvalidTransaction::FeeTokenPaused { address: Address::repeat_byte(0x20) })) => false)]
    #[test_case(TempoPoolTransactionError::AccessKeyExpired { expiry: 100, min_allowed: 200 } => false)]
    #[test_case(TempoPoolTransactionError::KeyAuthorizationExpired { expiry: 100, min_allowed: 200 } => false)]
    #[test_case(TempoPoolTransactionError::AddressCheck { address: Address::repeat_byte(0x20) } => false)]
    #[test_case(TempoPoolTransactionError::TooManyAuthorizations { count: 17, max_allowed: 16 } => false)]
    #[test_case(TempoPoolTransactionError::TooManyCalls { count: 33, max_allowed: 32 } => true)]
    #[test_case(TempoPoolTransactionError::WebAuthnSignatureTooLarge { size: 2049, max_allowed: 2048 } => true)]
    // Tempo intrinsic gas reads state, e.g. the caller's nonce for a 2D-nonce CREATE.
    #[test_case(TempoPoolTransactionError::Evm(HandlerError::IntrinsicGasTooLow { got: 21_000, required: 271_000 }) => false)]
    #[test_case(TempoPoolTransactionError::SubblockNonceKey => true)]
    #[test_case(TempoPoolTransactionError::Evm(HandlerError::external(TempoInvalidTransaction::CallsValidation("calls error"))) => true)]
    fn test_is_bad_transaction(err: TempoPoolTransactionError) -> bool {
        err.is_bad_transaction()
    }

    #[test_case(TxBuilder::eip1559(Address::random()).gas_limit(21000).build_eip1559() => true)]
    #[test_case(TxBuilder::aa(Address::random()).build() => true)]
    #[test_case(TxBuilder::aa(Address::random()).nonce_key(U256::ONE).build() => false)]
    fn test_requires_nonce_check(tx: TempoPooledTransaction) -> bool {
        tx.requires_nonce_check()
    }

    #[test]
    fn test_validate_blob_returns_not_blob_transaction() {
        let tx = TxBuilder::eip1559(Address::random())
            .gas_limit(21000)
            .build_eip1559();

        // Create a minimal sidecar (empty blobs)
        let sidecar = BlobTransactionSidecarVariant::Eip4844(Default::default());
        // Use a static reference to avoid needing KzgSettings::default()
        let settings = alloy_eips::eip4844::env_settings::EnvKzgSettings::Default.get();

        let result = tx.validate_blob(&sidecar, settings);

        assert!(matches!(
            result,
            Err(BlobTransactionValidationError::NotBlobTransaction(ty)) if ty == tx.ty()
        ));
    }

    #[test]
    fn test_take_blob_returns_none() {
        let mut tx = TxBuilder::eip1559(Address::random())
            .gas_limit(21000)
            .build_eip1559();
        let blob = tx.take_blob();
        assert!(matches!(blob, EthBlobTransactionSidecar::None));
    }

    #[test]
    fn test_pool_transaction_hash_and_sender() {
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).build();

        assert!(!tx.hash().is_zero(), "Hash should not be zero");
        assert_eq!(tx.sender(), sender);
        assert_eq!(tx.sender_ref(), &sender);
    }

    #[test]
    fn test_pool_transaction_clone_into_consensus() {
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).build();
        let hash = *tx.hash();

        let cloned = tx.clone_into_consensus();
        assert_eq!(cloned.tx_hash(), &hash);
        assert_eq!(cloned.signer(), sender);
    }

    #[test]
    fn test_pool_transaction_into_consensus() {
        let sender = Address::random();
        let tx = TxBuilder::aa(sender).build();
        let hash = *tx.hash();

        let consensus = tx.into_consensus();
        assert_eq!(consensus.tx_hash(), &hash);
        assert_eq!(consensus.signer(), sender);
    }

    #[test]
    fn test_pool_transaction_from_pooled() {
        let sender = Address::random();
        let nonce = 42u64;
        let aa_tx = TempoTransaction {
            chain_id: 1,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000,
            gas_limit: 1_000_000,
            calls: vec![Call::new(Address::random(), Bytes::new())],
            nonce_key: U256::ZERO,
            nonce,
            ..Default::default()
        };

        let aa_signed = aa_tx.into_signed(Signature::test_signature().into());
        let envelope: TempoTxEnvelope = aa_signed.into();
        let recovered = Recovered::new_unchecked(envelope, sender);

        let pooled = TempoPooledTransaction::from_pooled(recovered);
        assert_eq!(pooled.sender(), sender);
        assert_eq!(pooled.nonce(), nonce);
    }

    #[test_case(TxBuilder::aa(Address::ZERO).nonce_key(TEMPO_EXPIRING_NONCE_KEY).build())]
    #[test_case(TxBuilder::aa(Address::ZERO).build())]
    #[test_case(TxBuilder::eip1559(Address::ZERO).build_eip1559())]
    fn cached_raw_transaction_matches_recovery_on_miss_and_hit(fixture: TempoPooledTransaction) {
        let raw = fixture.encoded_2718();
        let decoded = TempoPooledTransaction::decode_raw_transaction(&raw).unwrap();
        let expected = TempoPooledTransaction::try_recover(decoded).unwrap();
        let cache = SenderRecoveryCache::new(16);
        assert_eq!(cache.get(expected.hash()), None);

        for _ in 0..2 {
            let pooled =
                TempoPooledTransaction::recover_raw_transaction_with_cache(&raw, &cache).unwrap();
            assert_eq!(pooled.sender(), expected.sender());
            assert_eq!(pooled.hash(), expected.hash());
            assert_eq!(pooled.expiring_nonce_hash, expected.expiring_nonce_hash);
            assert_eq!(pooled.encoded_length(), expected.encoded_length());
            assert_eq!(cache.get(pooled.hash()), Some(expected.sender()));
        }
    }

    #[test]
    fn cached_raw_transaction_rejects_trailing_data_on_hit() {
        let cache = SenderRecoveryCache::new(16);
        let mut raw = TxBuilder::aa(Address::ZERO).build().encoded_2718();
        let pooled =
            TempoPooledTransaction::recover_raw_transaction_with_cache(&raw, &cache).unwrap();
        assert_eq!(cache.get(pooled.hash()), Some(pooled.sender()));
        raw.push(0);
        assert!(matches!(
            TempoPooledTransaction::recover_raw_transaction_with_cache(&raw, &cache),
            Err(RawPoolTransactionError::FailedToDecodeSignedTransaction)
        ));
    }

    #[test]
    fn cached_raw_transaction_rejects_invalid_signature_without_caching() {
        let fixture = TxBuilder::aa(Address::ZERO)
            .nonce_key(TEMPO_EXPIRING_NONCE_KEY)
            .build();
        let invalid = resign_aa(
            &fixture,
            Signature::new(U256::ZERO, U256::ZERO, false).into(),
        );
        let cache = SenderRecoveryCache::new(16);
        assert!(matches!(
            TempoPooledTransaction::recover_raw_transaction_with_cache(
                &invalid.encoded_2718(),
                &cache
            ),
            Err(RawPoolTransactionError::InvalidTransactionSignature)
        ));
        assert_eq!(cache.get(invalid.hash()), None);
    }

    proptest! {
        #[test]
        fn proptest_recover_raw_transaction_precomputes_expiring_nonce_hash(
            mut tx in arb_sized::<TempoTransaction>(TEMPO_TRANSACTION_ARBITRARY_SIZE)
        ) {
            tx.nonce_key = TEMPO_EXPIRING_NONCE_KEY;
            let (pooled, envelope, sender, encoded_length) = raw_pooled_transaction(tx);
            let expected = envelope.as_aa().unwrap().expiring_nonce_hash(sender);
            let via_new = TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender));

            prop_assert!(pooled.is_expiring_nonce());
            prop_assert_eq!(pooled.encoded_length(), encoded_length);
            prop_assert_eq!(pooled.expiring_nonce_hash, Some(expected));
            prop_assert_eq!(pooled.expiring_nonce_hash(), via_new.expiring_nonce_hash());
            prop_assert_eq!(pooled.hash(), via_new.hash());
            prop_assert_eq!(pooled.sender(), via_new.sender());
        }

        #[test]
        fn proptest_recover_raw_transaction_matches_new_for_non_expiring_aa(
            mut tx in arb_sized::<TempoTransaction>(TEMPO_TRANSACTION_ARBITRARY_SIZE)
        ) {
            tx.nonce_key = U256::ZERO;
            let (pooled, envelope, sender, encoded_length) = raw_pooled_transaction(tx);
            let via_new = TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender));

            prop_assert!(!pooled.is_expiring_nonce());
            prop_assert_eq!(pooled.encoded_length(), encoded_length);
            prop_assert_eq!(pooled.expiring_nonce_hash, None);
            prop_assert_eq!(pooled.expiring_nonce_hash(), via_new.expiring_nonce_hash());
            prop_assert_eq!(pooled.hash(), via_new.hash());
            prop_assert_eq!(pooled.sender(), via_new.sender());
        }
    }

    #[test]
    fn test_transaction_trait_forwarding() {
        let sender = Address::random();
        let tx = TxBuilder::aa(sender)
            .gas_limit(1_000_000)
            .value(U256::from(500))
            .build();

        // Test various Transaction trait methods
        assert_eq!(tx.chain_id(), Some(42431));
        assert_eq!(tx.nonce(), 0);
        assert_eq!(tx.gas_limit(), 1_000_000);
        assert_eq!(tx.max_fee_per_gas(), 20_000_000_000);
        assert_eq!(tx.max_priority_fee_per_gas(), Some(1_000_000_000));
        assert!(tx.is_dynamic_fee());
        assert!(!tx.is_create());
    }

    #[test]
    fn test_cost_returns_zero() {
        let tx = TxBuilder::aa(Address::random())
            .gas_limit(1_000_000)
            .value(U256::from(1000))
            .build();

        // PoolTransaction::cost() returns &U256::ZERO for Tempo
        assert_eq!(*tx.cost(), U256::ZERO);
    }

    /// Collects the slots [`warm_payment_keccak_slots`] warms for `calls`.
    fn warmed_keccak_slots<'a>(
        calls: impl Iterator<Item = &'a [u8]>,
        sender: Address,
        fee_payer: Address,
    ) -> Vec<U256> {
        let mut slots = Vec::new();
        warm_payment_keccak_slots(calls, sender, fee_payer, |slot| slots.push(slot));
        slots
    }

    /// ABI-encoded calldata for every TIP-20 payment call, using `from` as the `transferFrom`
    /// owner and `to` as the recipient (and as `approve`'s spender), so callers can overlap
    /// those addresses with the sender and the fee payer.
    fn payment_calldatas(from: Address, to: Address) -> Vec<Bytes> {
        let (amount, memo) = (U256::from(7u64), B256::repeat_byte(0xab));

        vec![
            ITIP20::transferCall { to, amount }.abi_encode().into(),
            ITIP20::transferWithMemoCall { to, amount, memo }
                .abi_encode()
                .into(),
            ITIP20::transferFromCall { from, to, amount }
                .abi_encode()
                .into(),
            ITIP20::transferFromWithMemoCall {
                from,
                to,
                amount,
                memo,
            }
            .abi_encode()
            .into(),
            ITIP20::approveCall {
                spender: to,
                amount,
            }
            .abi_encode()
            .into(),
            ITIP20::mintCall { to, amount }.abi_encode().into(),
            ITIP20::mintWithMemoCall { to, amount, memo }
                .abi_encode()
                .into(),
            ITIP20::burnCall { amount }.abi_encode().into(),
            ITIP20::burnWithMemoCall { amount, memo }
                .abi_encode()
                .into(),
        ]
    }

    #[test]
    fn warmed_keccak_slots_for_payment_shapes() {
        let [sender, fee_payer, from, to] = [0x11, 0x22, 0x33, 0x44].map(Address::repeat_byte);
        let amount = U256::random();
        let balance = |addr: Address| addr.mapping_slot(tip20_slots::BALANCES);
        let allowance = |addr: Address| addr.mapping_slot(tip20_slots::ALLOWANCES);
        let policy = |addr: Address| {
            let slot = addr.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES);
            [slot, keccak256(slot.to_be_bytes::<32>()).into()]
        };

        let cases = [
            (
                &ITIP20::transferCall { to, amount }.abi_encode(),
                fee_payer,
                vec![balance(sender), balance(to), policy(to)[0], policy(to)[1]],
            ),
            (
                &ITIP20::transferCall {
                    to: fee_payer,
                    amount,
                }
                .abi_encode(),
                fee_payer,
                vec![balance(sender), policy(fee_payer)[0], policy(fee_payer)[1]],
            ),
            (
                &ITIP20::transferCall { to, amount }.abi_encode(),
                sender,
                vec![balance(to), policy(to)[0], policy(to)[1]],
            ),
            (
                &ITIP20::transferFromCall { from, to, amount }.abi_encode(),
                fee_payer,
                vec![
                    balance(sender),
                    balance(from),
                    balance(to),
                    policy(to)[0],
                    policy(to)[1],
                    allowance(from),
                    sender.mapping_slot(allowance(from)),
                ],
            ),
            (
                &ITIP20::approveCall {
                    spender: to,
                    amount,
                }
                .abi_encode(),
                fee_payer,
                vec![balance(sender)],
            ),
        ];
        for (input, payer, expected) in cases {
            assert_eq!(
                warmed_keccak_slots(core::iter::once(input.as_slice()), sender, payer),
                expected,
            );
        }
    }

    #[test]
    fn warmed_keccak_slots_skip_non_payment_and_truncated_calldata() {
        let (sender, fee_payer) = (Address::repeat_byte(0x11), Address::repeat_byte(0x22));

        let mut unknown_selector = ITIP20::transferCall {
            to: Address::repeat_byte(0x33),
            amount: U256::ONE,
        }
        .abi_encode();
        unknown_selector[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let mut inputs: Vec<Bytes> = vec![
            Bytes::new(),
            unknown_selector.into(),
            ITIP20::claimRewardsCall {}.abi_encode().into(),
            ITIP20::setRewardRecipientCall {
                recipient: Address::repeat_byte(0x33),
            }
            .abi_encode()
            .into(),
        ];

        // truncations of otherwise valid payment calldata must be ignored, not panic
        for calldata in payment_calldatas(Address::repeat_byte(0x44), Address::repeat_byte(0x55)) {
            for len in [0, 3, 4, 5, calldata.len() - 1] {
                inputs.push(calldata.slice(..len));
            }
        }

        for input in &inputs {
            let once = || core::iter::once(input.as_ref());

            // same sender and fee payer: nothing at all is warmed
            assert!(warmed_keccak_slots(once(), sender, sender).is_empty());

            // separate fee payer: only the unconditional `balances[sender]` slot
            assert_eq!(
                warmed_keccak_slots(once(), sender, fee_payer),
                vec![sender.mapping_slot(tip20_slots::BALANCES)],
            );
        }
    }

    #[test]
    fn primitive_granted_key_is_an_authority() {
        let sender = Address::random();
        let signer = PrivateKeySigner::random();
        let key_id = Address::random();
        let grant = |key_type| {
            let authorization =
                KeyAuthorization::unrestricted(42431, key_type, key_id).with_account(sender);
            let signature = signer
                .sign_hash_sync(&authorization.signature_hash())
                .unwrap();
            TxBuilder::aa(sender)
                .key_authorization(
                    authorization.into_signed(PrimitiveSignature::Secp256k1(signature)),
                )
                .build()
        };

        let primitive = grant(SignatureType::Secp256k1);
        assert!(primitive.has_authority_in(&AddressSet::from_iter([key_id])));
        assert!(!primitive.has_authority_in(&AddressSet::from_iter([Address::random()])));
        // Only the grantor signs the grant, so its key ID isn't charged against pool limits.
        assert!(!primitive.authorities().contains(&Some(key_id)));
        // A configurable grant's validity doesn't depend on its key ID's commitment value.
        let configurable = grant(SignatureType::ConfigurableAccount);
        assert!(!configurable.has_authority_in(&AddressSet::from_iter([key_id])));
    }

    /// A Tempo transaction carrying `signature`, whose body has `input_len` bytes of call input.
    fn aa_envelope(signature: TempoSignature, input_len: usize) -> TempoTxEnvelope {
        let tx = TempoTransaction {
            chain_id: 1,
            gas_limit: 1_000_000,
            calls: vec![Call {
                to: TxKind::Call(Address::with_last_byte(2)),
                value: U256::ZERO,
                input: vec![0; input_len].into(),
            }],
            ..Default::default()
        };
        tx.into_signed(signature).into()
    }

    /// An SLH-DSA signature that does not verify over anything.
    fn unverifiable_slh_dsa() -> PrimitiveSignature {
        PrimitiveSignature::SlhDsa128s(Box::new(SlhDsa128sSignature {
            public_key: B256::repeat_byte(0x11),
            signature: alloy_primitives::FixedBytes::repeat_byte(0x22),
        }))
    }

    fn assert_oversized(error: &InvalidPoolTransactionError, size: usize) {
        assert!(
            matches!(
                error,
                InvalidPoolTransactionError::OversizedData { size: s, limit }
                    if *s == size && *limit == MAX_AA_TX_ENCODED_BYTES
            ),
            "{error:?}"
        );
    }

    fn raw_oversized_size(error: RawPoolTransactionError) -> InvalidPoolTransactionError {
        let RawPoolTransactionError::Other(error) = error else {
            panic!("expected a size rejection, got {error:?}");
        };
        *error
            .downcast::<InvalidPoolTransactionError>()
            .expect("size rejection")
    }

    #[test]
    fn raw_tempo_transaction_above_size_limit_rejected_before_decoding() {
        // Not a decodable transaction: only the size check can reject it as oversized.
        let mut raw = vec![0; MAX_AA_TX_ENCODED_BYTES + 1];
        raw[0] = TEMPO_TX_TYPE_ID;
        let cache = SenderRecoveryCache::new(4);
        for error in [
            TempoPooledTransaction::recover_raw_transaction(&raw).unwrap_err(),
            TempoPooledTransaction::recover_raw_transaction_with_cache(&raw, &cache).unwrap_err(),
        ] {
            assert_oversized(&raw_oversized_size(error), raw.len());
        }

        // At the limit, or for another type, decoding runs and fails.
        raw.pop();
        assert!(matches!(
            TempoPooledTransaction::recover_raw_transaction(&raw),
            Err(RawPoolTransactionError::FailedToDecodeSignedTransaction)
        ));
        raw.push(0);
        raw[0] = 0x02;
        assert!(matches!(
            TempoPooledTransaction::recover_raw_transaction(&raw),
            Err(RawPoolTransactionError::FailedToDecodeSignedTransaction)
        ));
    }

    #[test]
    fn decoded_slh_dsa_transaction_above_size_limit_not_recovered() {
        let signer = PrivateKeySigner::from_bytes(&B256::with_last_byte(1)).unwrap();
        let sign = |input_len| {
            let unsigned = aa_envelope(TempoSignature::default(), input_len);
            let tx = unsigned.as_aa().unwrap().tx().clone();
            let signature = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
            TempoTxEnvelope::from(tx.into_signed(signature.into()))
        };
        let cache = SenderRecoveryCache::new(4);

        // An oversized SLH-DSA transaction is refused before its signature is verified.
        let slh_dsa = aa_envelope(
            TempoSignature::Primitive(unverifiable_slh_dsa()),
            MAX_AA_TX_ENCODED_BYTES,
        );
        assert!(slh_dsa.encode_2718_len() > MAX_AA_TX_ENCODED_BYTES);
        assert!(TempoPooledTransaction::try_recover(slh_dsa.clone()).is_err());
        assert!(TempoPooledTransaction::try_recover_with_cache(slh_dsa, &cache).is_err());

        // Other transactions recover at any size, so a failed recovery (scored against a peer)
        // never stands in for the validator's size rejection.
        for input_len in [1024, MAX_AA_TX_ENCODED_BYTES] {
            let tx = sign(input_len);
            assert_eq!(
                TempoPooledTransaction::try_recover(tx.clone())
                    .unwrap()
                    .sender(),
                signer.address()
            );
            assert_eq!(
                TempoPooledTransaction::try_recover_with_cache(tx, &cache)
                    .unwrap()
                    .sender(),
                signer.address()
            );
        }
    }

    #[test]
    fn post_quantum_rejected_before_t15_without_verification() {
        let standalone = aa_envelope(TempoSignature::Primitive(unverifiable_slh_dsa()), 0);
        // An ML-DSA signature over another digest.
        let ml_dsa = aa_envelope(
            TempoSignature::Primitive(post_quantum_test_utils::sign(
                SignatureType::MlDsa65,
                1,
                &B256::ZERO,
            )),
            0,
        );
        let approval = ConfigurableAccountSignature::try_new(
            Address::with_last_byte(0xaa),
            configurable_account_signature(1, 1).config().clone(),
            vec![unverifiable_slh_dsa()],
        )
        .unwrap();
        let configurable = aa_envelope(TempoSignature::ConfigurableAccount(approval.clone()), 0);
        let keychain = aa_envelope(
            TempoSignature::Keychain(KeychainSignature::new(
                Address::with_last_byte(0xaa),
                PrimitiveSignature::Secp256k1(Signature::test_signature()),
            )),
            0,
        );
        let mut grant_body = keychain.as_aa().unwrap().tx().clone();
        grant_body.key_authorization = Some(
            KeyAuthorization::unrestricted(1, SignatureType::Secp256k1, Address::with_last_byte(3))
                .into_signed(approval),
        );
        let grant = TempoTxEnvelope::from(grant_body.into_signed(TempoSignature::Primitive(
            PrimitiveSignature::Secp256k1(Signature::test_signature()),
        )));

        for envelope in [standalone, ml_dsa, configurable, grant] {
            // Recovery would fail: the signature doesn't verify.
            assert!(envelope.recover_signer().is_err());
            let error = TempoPooledTransaction::ensure_signature_types_active(
                &envelope,
                TempoHardfork::T14,
            )
            .unwrap_err();
            let error = error
                .downcast_other_ref::<TempoPoolTransactionError>()
                .and_then(|error| match error {
                    TempoPoolTransactionError::Evm(error) => {
                        error.external_ref::<TempoInvalidTransaction>()
                    }
                    _ => None,
                });
            assert!(
                matches!(
                    error,
                    Some(TempoInvalidTransaction::ConfigurableAccount(
                        ConfigurableAccountError::InactiveSignatureType
                    ))
                ),
                "{error:?}"
            );
            TempoPooledTransaction::ensure_signature_types_active(&envelope, TempoHardfork::T15)
                .unwrap();
        }

        // Transactions without post-quantum signatures pass before T15.
        TempoPooledTransaction::ensure_signature_types_active(&keychain, TempoHardfork::T14)
            .unwrap();
    }

    #[test]
    fn valid_slh_dsa_transaction_recovers_after_t15() {
        let unsigned = aa_envelope(TempoSignature::default(), 0);
        let tx = unsigned.as_aa().unwrap().tx().clone();
        let signature =
            post_quantum_test_utils::sign(SignatureType::SlhDsa128s, 0x42, &tx.signature_hash());
        let envelope = TempoTxEnvelope::from(tx.into_signed(TempoSignature::Primitive(signature)));

        TempoPooledTransaction::ensure_signature_types_active(&envelope, TempoHardfork::T15)
            .unwrap();
        let raw = envelope.encoded_2718();
        TempoPooledTransaction::ensure_raw_aa_size(&raw, MAX_AA_TX_ENCODED_BYTES).unwrap();
        let pooled = TempoPooledTransaction::recover_raw_transaction(&raw).unwrap();
        assert_eq!(
            pooled.sender(),
            post_quantum_test_utils::address(SignatureType::SlhDsa128s, 0x42)
        );
    }
}

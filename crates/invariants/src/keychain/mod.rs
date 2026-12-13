//! The account keychain: the access key that signed a committed transaction, judged against its
//! row and spending limits around the transaction, and the key authorization it carried.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use alloy_primitives::{Address, B256, Log, U256};
use alloy_sol_types::SolEventInterface;
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    IAccountKeychain::{AccessKeySpend, IAccountKeychainEvents, SpendingLimitUpdated},
    PATH_USD_ADDRESS,
};
use tempo_precompiles::{
    account_keychain::{
        AccountKeychain, AuthorizedKey, SpendingLimitState, SpendingLimitStateHandler,
        StoredSignatureType, ZERO_PERIODIC_REMAINING_SENTINEL, slots,
    },
    error::Result as PrecompileResult,
    storage::{LayoutCtx, Slot, Storable, StorableType as _, StorageKey as _, StorageOps},
};
use tempo_primitives::TempoTxEnvelope;

use crate::{
    Change, TempoEvmKind, TempoHardfork, Tx, TxWrite,
    configurable_account::Role,
    fee_amm,
    model::{Reader, Scope, around},
    storage::{Changed, Diff},
};

pub mod authorization;
mod calls;
mod checks;
pub mod probe;

pub use checks::{
    CALL, CHECKS, EXPIRED, FEE_REFUND, FLOW_CHECKS, KEY_EVENTS, KEY_LIFECYCLE, LIMITS, REVOKED,
    SPEND_LIMIT, WITNESS,
};

/// Counter of account keychain view or probe reads that failed unexpectedly.
pub const VIEW: &str = "TEMPO-KEYCHAIN-VIEW";

const MAX_PROBED_KEYS: usize = 16;
const MAX_PROBED_LIMITS: usize = 16;

/// A committed transaction signed by `key_id`, one of its sender's access keys.
#[derive(Debug, Clone)]
pub struct AccessKeyTx {
    /// The transaction.
    pub tx: Arc<Tx>,
    /// The access key that signed it.
    pub key_id: Address,
    /// The key's row before and after the transaction.
    pub key: Change<AuthorizedKey>,
    /// The key's row as the transaction's own key authorization registers it, if it does.
    pub registered: Option<AuthorizedKey>,
    /// The token the fee was paid in, `Some(None)` when none was, `None` when calls were not
    /// traced.
    pub fee_token: Option<Option<Address>>,
    /// The key's limits per token: the fee token's first, then the tokens in the order the keychain
    /// first logged a spend of them.
    pub tokens: Vec<TokenSpends>,
}

/// An access key's limit in one token around its transaction, and the spends it logged in it.
#[derive(Debug, Clone)]
pub struct TokenSpends {
    /// The token.
    pub token: Address,
    /// The key's limit in the token before and after the transaction.
    pub limit: Change<SpendingLimitState>,
    /// The spends, in log order.
    pub spends: Vec<AccessKeySpend>,
    /// Whether the transaction also set the key's limit in the token.
    pub limit_updated: bool,
    /// The remainders the transaction wrote to the limit before settling its fee, in order; `None`
    /// when it failed or its writes were not recorded.
    pub written: Option<Vec<U256>>,
}

impl TokenSpends {
    /// What the key could spend of the token as `k` started: the limit `k`'s own authorization set,
    /// else the full limit once a periodic limit's period has ended, else the prior remainder.
    fn start(&self, k: &AccessKeyTx) -> U256 {
        let before = &self.limit.before;
        if k.registered.is_some() {
            U256::from(self.limit.after.max)
        } else if before.period != 0 && k.tx.block.timestamp >= before.period_end {
            U256::from(before.max)
        } else {
            remaining(before.remaining, before.period)
        }
    }
}

impl fmt::Display for TokenSpends {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token {}", self.token)
    }
}

impl AccessKeyTx {
    /// The key's row its spends are judged by: as the transaction's own authorization registered
    /// it, else as it stood before the transaction.
    pub fn spending_key(&self) -> &AuthorizedKey {
        self.registered.as_ref().unwrap_or(&self.key.before)
    }

    /// The tokens whose limits the spend checks judge: none unless the key enforces limits, and
    /// not those whose limit the transaction also sets.
    fn limited_tokens(&self) -> impl Iterator<Item = &TokenSpends> {
        self.tokens
            .iter()
            .filter(|token| self.spending_key().enforce_limits && !token.limit_updated)
    }
}

impl fmt::Display for AccessKeyTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} signed by access key {}", self.tx, self.key_id)
    }
}

/// What a limit of `period` storing `stored` lets its key spend: a periodic limit stores a
/// spent-down period as `U256::MAX`, so that its row stays distinguishable from an unset one.
fn remaining(stored: U256, period: u64) -> U256 {
    if period != 0 && stored == ZERO_PERIODIC_REMAINING_SENTINEL {
        U256::ZERO
    } else {
        stored
    }
}

fn key_around<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    account: Address,
    key_id: Address,
) -> Option<Change<AuthorizedKey>> {
    let row = Slot::<AuthorizedKey>::new(
        key_id.mapping_slot(account.mapping_slot(slots::KEYS)),
        ACCOUNT_KEYCHAIN_ADDRESS,
    );
    around(reader, diff, &row)
}

/// The storage of `account`'s access key `key_id`'s limit in `token`.
fn limit_row(account: Address, key_id: Address, token: Address) -> SpendingLimitStateHandler {
    SpendingLimitState::handle(
        token.mapping_slot(
            AccountKeychain::spending_limit_key(account, key_id)
                .mapping_slot(slots::SPENDING_LIMITS),
        ),
        LayoutCtx::FULL,
        ACCOUNT_KEYCHAIN_ADDRESS,
    )
}

fn limit_around<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    account: Address,
    key_id: Address,
    token: Address,
) -> Option<Change<SpendingLimitState>> {
    let limit = limit_row(account, key_id, token);
    let remaining = around(reader, diff, &limit.remaining)?;
    let max = around(reader, diff, &limit.max)?;
    let period = around(reader, diff, &limit.period)?;
    let period_end = around(reader, diff, &limit.period_end)?;
    Some(Change {
        before: SpendingLimitState {
            remaining: remaining.before,
            max: max.before,
            period: period.before,
            period_end: period_end.before,
        },
        after: SpendingLimitState {
            remaining: remaining.after,
            max: max.after,
            period: period.after,
            period_end: period_end.after,
        },
    })
}

/// Check lifecycle transitions and views independently of the transaction's signer.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let timestamp = scope.block.timestamp;
    let Some(diff) = scope.diff else {
        if (scope.selected)(&ACCOUNT_KEYCHAIN_ADDRESS) {
            let at = probe_at_snapshot(reader, timestamp);
            reader.probe::<probe::KeychainProbe>(&at, ACCOUNT_KEYCHAIN_ADDRESS, VIEW);
        }
        return;
    };
    if !reader.is_precompile(&ACCOUNT_KEYCHAIN_ADDRESS) {
        return;
    }
    if let Some(flows) = Flows::read(reader, diff, timestamp) {
        let at = probe_at_step(reader, &flows, timestamp);
        reader.run(FLOW_CHECKS, &flows);
        reader.probe::<probe::KeychainProbe>(&at, ACCOUNT_KEYCHAIN_ADDRESS, VIEW);
    }
    let Some(tx) = diff.ran.tx() else {
        return;
    };
    let TempoTxEnvelope::AA(aa) = tx.inner() else {
        return;
    };
    let account = tx.signer();
    let access_key = tx
        .authority
        .keys
        .iter()
        .find(|key| key.role == Role::AccessKey)
        .map(|key| key.account);
    let access_key = match access_key {
        Some(key_id) => {
            let Some(key) = key_around(reader, diff, account, key_id) else {
                return;
            };
            Some((key_id, key))
        }
        None => None,
    };
    let authorization = aa.tx().key_authorization.as_ref();
    if let Some(authorization) = authorization
        && let Some(model) = authorization::KeyAuthorizationTx::new(
            reader,
            diff,
            tx,
            authorization,
            access_key
                .as_ref()
                .map(|(key_id, key)| (*key_id, key.before.clone())),
        )
    {
        reader.run(authorization::CHECKS, &model);
    }
    let Some((key_id, key)) = access_key else {
        return;
    };
    let updated: Vec<_> = diff
        .events::<SpendingLimitUpdated>(ACCOUNT_KEYCHAIN_ADDRESS)
        .into_iter()
        .filter(|update| update.account == account && update.publicKey == key_id)
        .map(|update| update.token)
        .collect();
    // Settlement's `Transfer` names the fee token, and is kept when the transaction fails. A zone
    // escrows the fee without a log and logs only its payment to the beneficiary.
    let settled_to = match tx.block.kind {
        TempoEvmKind::L1 => fee_amm::TIP_FEE_MANAGER_ADDRESS,
        TempoEvmKind::Zone => tx.block.beneficiary,
    };
    let fee_token = fee_amm::settlement(diff, settled_to).map(|mut transfers| {
        transfers
            .find(|(_, transfer)| transfer.from == tx.fee_payer)
            .map(|(token, _)| token)
    });
    let spends: Vec<_> = diff
        .events::<AccessKeySpend>(ACCOUNT_KEYCHAIN_ADDRESS)
        .into_iter()
        .filter(|spend| spend.account == account && spend.publicKey == key_id)
        .collect();
    let mut tokens: Vec<TokenSpends> = Vec::new();
    for token in fee_token
        .flatten()
        .into_iter()
        .chain(spends.iter().map(|spend| spend.token))
    {
        if tokens.iter().any(|t| t.token == token) {
            continue;
        }
        let Some(limit) = limit_around(reader, diff, account, key_id, token) else {
            return;
        };
        let remaining_slot = limit_row(account, key_id, token).remaining.slot();
        let written = tx.writes.as_ref().map(|writes| {
            writes
                .iter()
                .filter_map(|write| match write {
                    TxWrite::Persistent(change)
                        if change.address == ACCOUNT_KEYCHAIN_ADDRESS
                            && change.slot == remaining_slot =>
                    {
                        Some(change.after)
                    }
                    _ => None,
                })
                .collect()
        });
        tokens.push(TokenSpends {
            token,
            limit,
            spends: spends
                .iter()
                .filter(|spend| spend.token == token)
                .cloned()
                .collect(),
            limit_updated: updated.contains(&token),
            written,
        });
    }
    let registered = authorization
        .filter(|authorization| authorization.key_id == key_id)
        .and_then(authorization::registered_key);
    reader.run(
        CHECKS,
        &AccessKeyTx {
            tx: Arc::clone(tx),
            key_id,
            key,
            registered,
            fee_token,
            tokens,
        },
    );
}

/// Decoded raw word of `AccountKeychain.keys[account][keyId]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StoredKey {
    Valid(AuthorizedKey),
    Corrupt(U256),
}

struct SingleWord(U256);

impl StorageOps for SingleWord {
    fn load(&self, _slot: U256) -> PrecompileResult<U256> {
        Ok(self.0)
    }

    fn store(&mut self, _slot: U256, _value: U256) -> PrecompileResult<()> {
        unreachable!("read-only word decoder")
    }
}

impl StoredKey {
    pub(super) fn decode(word: U256) -> Self {
        match AuthorizedKey::load(&SingleWord(word), U256::ZERO, LayoutCtx::FULL) {
            Ok(key) => Self::Valid(key),
            Err(_) => Self::Corrupt(word),
        }
    }

    pub(super) fn as_valid(&self) -> Option<&AuthorizedKey> {
        match self {
            Self::Valid(key) => Some(key),
            Self::Corrupt(_) => None,
        }
    }
}

/// Computes `(remaining, period_end)` for a stored key and limit state at `timestamp`, matching
/// `AccountKeychain::effective_limit_state_with_key`.
pub(super) fn expected_effective_limit(
    key_id: Address,
    key: &AuthorizedKey,
    limit: &SpendingLimitState,
    timestamp: u64,
) -> (U256, u64) {
    if key_id.is_zero() || key.is_revoked || timestamp >= key.expiry {
        return (U256::ZERO, 0);
    }
    if limit.period == 0 {
        return (limit.remaining, 0);
    }
    let remaining = remaining(limit.remaining, limit.period);
    if timestamp < limit.period_end {
        return (remaining, limit.period_end);
    }
    let elapsed = timestamp.saturating_sub(limit.period_end);
    let periods_elapsed = (elapsed / limit.period).saturating_add(1);
    let advance = limit.period.saturating_mul(periods_elapsed);
    let next_end = limit.period_end.saturating_add(advance);
    (U256::from(limit.max), next_end)
}

/// What a step changed in the account keychain's keys, limits, witnesses, events, and calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    is_tx: bool,
    tx_success: bool,
    timestamp: u64,
    spec: TempoHardfork,
    keys: Vec<KeyFlow>,
    limits: Vec<LimitFlow>,
    witnesses: Vec<WitnessFlow>,
    calls: Vec<calls::KeychainCall>,
}

impl Flows {
    fn read<R: Reader>(reader: &mut R, diff: &Diff, timestamp: u64) -> Option<Self> {
        let has_writes = diff.contracts().any(|c| c == ACCOUNT_KEYCHAIN_ADDRESS);
        let has_logs = diff.logs_from(ACCOUNT_KEYCHAIN_ADDRESS).next().is_some();
        let has_calls = diff
            .calls_to(ACCOUNT_KEYCHAIN_ADDRESS)
            .any(|f| f.committed && calls::is_keychain_call(f));
        if !has_writes && !has_logs && !has_calls {
            return None;
        }

        let kc = AccountKeychain::new();
        let spec = reader.spec();

        let mut written_keys: BTreeSet<(Address, Address)> = BTreeSet::new();
        for (account, key_map) in kc.keys.changed(diff) {
            for (key_id, _) in key_map.changed(diff) {
                written_keys.insert((account, key_id));
            }
        }

        let mut written_witnesses: BTreeMap<(Address, B256), Change<bool>> = BTreeMap::new();
        for (account, witness_map) in kc.key_authorization_witnesses.changed(diff) {
            for (witness, slot) in witness_map.changed(diff) {
                if let Some(change) = slot.changed(diff) {
                    written_witnesses.insert((account, witness), change);
                }
            }
        }

        // Track all changed spending_limits buckets by hash key, to pair with known (account, keyId).
        let mut written_limit_tokens: BTreeMap<B256, BTreeSet<Address>> = BTreeMap::new();
        for (limit_key, token_map) in kc.spending_limits.changed(diff) {
            let tokens = written_limit_tokens.entry(limit_key).or_default();
            for (token, _) in token_map.changed(diff) {
                tokens.insert(token);
            }
        }

        let mut key_events: BTreeMap<(Address, Address), KeyEventSummary> = BTreeMap::new();
        let mut limit_events: BTreeMap<(Address, Address, Address), LimitEventSummary> =
            BTreeMap::new();
        let mut witness_burned_events: BTreeSet<(Address, B256)> = BTreeSet::new();

        for (idx, event) in keychain_events(diff.logs_from(ACCOUNT_KEYCHAIN_ADDRESS)).enumerate() {
            match event {
                IAccountKeychainEvents::KeyAuthorized(e) => {
                    let entry = key_events.entry((e.account, e.publicKey)).or_default();
                    entry.authorized.push(AuthorizedEvent {
                        order: idx,
                        signature_type: e.signatureType,
                        expiry: e.expiry,
                    });
                }
                IAccountKeychainEvents::AdminKeyAuthorized(e) => {
                    key_events
                        .entry((e.account, e.publicKey))
                        .or_default()
                        .admin_authorized += 1;
                }
                IAccountKeychainEvents::KeyRevoked(e) => {
                    key_events
                        .entry((e.account, e.publicKey))
                        .or_default()
                        .revoked
                        .push(idx);
                }
                IAccountKeychainEvents::SpendingLimitUpdated(e) => {
                    key_events
                        .entry((e.account, e.publicKey))
                        .or_default()
                        .limit_updated = true;
                    let entry = limit_events
                        .entry((e.account, e.publicKey, e.token))
                        .or_default();
                    entry.updates.push((idx, e.newLimit));
                }
                IAccountKeychainEvents::AccessKeySpend(e) => {
                    let entry = limit_events
                        .entry((e.account, e.publicKey, e.token))
                        .or_default();
                    entry.spends += 1;
                    entry.last_spend_order = Some(idx);
                }
                IAccountKeychainEvents::KeyAuthorizationWitnessBurned(e) => {
                    witness_burned_events.insert((e.account, e.witness));
                }
                IAccountKeychainEvents::KeyAuthorizationWitness(_) => {}
            }
        }

        let calls = if has_calls {
            calls::read(reader, diff, timestamp)
        } else {
            Vec::new()
        };

        if written_keys.is_empty()
            && written_witnesses.is_empty()
            && written_limit_tokens.is_empty()
            && key_events.is_empty()
            && limit_events.is_empty()
            && witness_burned_events.is_empty()
            && calls.is_empty()
        {
            return None;
        }

        let all_keys: BTreeSet<(Address, Address)> = written_keys
            .iter()
            .copied()
            .chain(key_events.keys().copied())
            .chain(calls.iter().filter_map(calls::KeychainCall::key_pair))
            .collect();

        let mut keys = Vec::with_capacity(all_keys.len());
        let mut key_states: BTreeMap<(Address, Address), (Option<StoredKey>, Option<StoredKey>)> =
            BTreeMap::new();
        for (account, key_id) in all_keys {
            let (before, after) = read_key_around(reader, diff, &kc, account, key_id);
            key_states.insert((account, key_id), (before.clone(), after.clone()));
            let ev = key_events.remove(&(account, key_id)).unwrap_or_default();
            keys.push(KeyFlow {
                account,
                key_id,
                written: written_keys.contains(&(account, key_id)),
                before,
                after,
                authorized: ev.authorized,
                admin_authorized: ev.admin_authorized,
                revoked: ev.revoked,
                limit_updated: ev.limit_updated,
            });
        }

        // Collect every (account, key_id, token) triple touched via events, calls, or storage.
        let mut all_limits: BTreeSet<(Address, Address, Address)> =
            limit_events.keys().copied().collect();
        for &(account, key_id) in key_states.keys() {
            let limit_key = AccountKeychain::spending_limit_key(account, key_id);
            if let Some(tokens) = written_limit_tokens.get(&limit_key) {
                for &token in tokens {
                    all_limits.insert((account, key_id, token));
                }
            }
        }

        let mut limits = Vec::with_capacity(all_limits.len());
        for (account, key_id, token) in all_limits {
            let (key_before, key_after) = key_states
                .get(&(account, key_id))
                .cloned()
                .unwrap_or_else(|| read_key_around(reader, diff, &kc, account, key_id));
            let (before, after) = limit_around(reader, diff, account, key_id, token)
                .map_or((None, None), |change| {
                    (Some(change.before), Some(change.after))
                });
            let ev = limit_events
                .remove(&(account, key_id, token))
                .unwrap_or_default();
            let key_flow = keys
                .iter()
                .find(|k| k.account == account && k.key_id == key_id);
            let authorized_expiry = key_flow.and_then(|k| k.authorized.last()).map(|a| a.expiry);
            let revoked_in_step = key_flow.is_some_and(|k| !k.revoked.is_empty());
            limits.push(LimitFlow {
                account,
                key_id,
                token,
                key_before,
                key_after,
                authorized_expiry,
                revoked_in_step,
                before,
                after,
                updates: ev.updates,
                spends: ev.spends,
                last_spend_order: ev.last_spend_order,
            });
        }

        let all_witnesses: BTreeSet<(Address, B256)> = written_witnesses
            .keys()
            .copied()
            .chain(witness_burned_events.iter().copied())
            .collect();
        let mut witnesses = Vec::with_capacity(all_witnesses.len());
        for (account, witness) in all_witnesses {
            let burned = written_witnesses.remove(&(account, witness)).or_else(|| {
                around(
                    reader,
                    diff,
                    &kc.key_authorization_witnesses[account][witness],
                )
            });
            witnesses.push(WitnessFlow {
                account,
                witness,
                burned,
                event_emitted: witness_burned_events.contains(&(account, witness)),
            });
        }

        let tx = diff.ran.tx();
        Some(Self {
            is_tx: tx.is_some(),
            tx_success: tx.is_some_and(|t| t.success()),
            timestamp,
            spec,
            keys,
            limits,
            witnesses,
            calls,
        })
    }
}

fn read_key_around<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    kc: &AccountKeychain,
    account: Address,
    key_id: Address,
) -> (Option<StoredKey>, Option<StoredKey>) {
    let slot = kc.keys[account][key_id].expiry.slot();
    let after_word = reader.sload(ACCOUNT_KEYCHAIN_ADDRESS, slot);
    let before_word = diff
        .word_before(ACCOUNT_KEYCHAIN_ADDRESS, slot)
        .or(after_word);
    (
        before_word.map(StoredKey::decode),
        after_word.map(StoredKey::decode),
    )
}

pub(super) fn read_limit_now<R: Reader>(
    reader: &mut R,
    kc: &AccountKeychain,
    account: Address,
    key_id: Address,
    token: Address,
) -> Option<SpendingLimitState> {
    let limit_key = AccountKeychain::spending_limit_key(account, key_id);
    let slot = &kc.spending_limits[limit_key][token];
    let remaining = reader.read(&slot.remaining)?;
    let max = reader.read(&slot.max)?;
    let period = reader.read(&slot.period)?;
    let period_end = reader.read(&slot.period_end)?;
    Some(SpendingLimitState {
        remaining,
        max,
        period,
        period_end,
    })
}

pub(super) fn signature_type_allowed(spec: TempoHardfork, ty: StoredSignatureType) -> bool {
    tempo_primitives::transaction::SignatureType::from(ty).is_active_at(spec)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthorizedEvent {
    order: usize,
    signature_type: u8,
    expiry: u64,
}

#[derive(Default)]
struct KeyEventSummary {
    authorized: Vec<AuthorizedEvent>,
    admin_authorized: usize,
    revoked: Vec<usize>,
    limit_updated: bool,
}

#[derive(Default)]
struct LimitEventSummary {
    updates: Vec<(usize, U256)>,
    spends: usize,
    last_spend_order: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyFlow {
    account: Address,
    key_id: Address,
    written: bool,
    before: Option<StoredKey>,
    after: Option<StoredKey>,
    authorized: Vec<AuthorizedEvent>,
    admin_authorized: usize,
    revoked: Vec<usize>,
    limit_updated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LimitFlow {
    account: Address,
    key_id: Address,
    token: Address,
    key_before: Option<StoredKey>,
    key_after: Option<StoredKey>,
    authorized_expiry: Option<u64>,
    revoked_in_step: bool,
    before: Option<SpendingLimitState>,
    after: Option<SpendingLimitState>,
    updates: Vec<(usize, U256)>,
    spends: usize,
    last_spend_order: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WitnessFlow {
    account: Address,
    witness: B256,
    burned: Option<Change<bool>>,
    event_emitted: bool,
}

pub(super) fn keychain_events<'a>(
    logs: impl Iterator<Item = &'a Log> + 'a,
) -> impl Iterator<Item = IAccountKeychainEvents> + 'a {
    logs.filter_map(|log| IAccountKeychainEvents::decode_log(log).ok().map(|e| e.data))
}

fn probe_at_step<R: Reader>(reader: &mut R, flows: &Flows, timestamp: u64) -> probe::At {
    let kc = AccountKeychain::new();
    let mut seen_keys = BTreeSet::new();
    let mut keys = Vec::new();

    for k in &flows.keys {
        if keys.len() >= MAX_PROBED_KEYS {
            break;
        }
        if seen_keys.insert((k.account, k.key_id)) {
            let stored = k.after.as_ref().and_then(StoredKey::as_valid).cloned();
            let limit_key = AccountKeychain::spending_limit_key(k.account, k.key_id);
            let is_scoped = reader.read(&kc.key_scopes[limit_key].is_scoped);
            keys.push(probe::TargetKey {
                account: k.account,
                key_id: k.key_id,
                stored,
                is_scoped,
            });
        }
    }

    if keys.len() < MAX_PROBED_KEYS
        && seen_keys.insert((probe::PROBE_ACCOUNT, probe::PROBE_MISSING_KEY))
    {
        keys.push(read_target_key(
            reader,
            &kc,
            probe::PROBE_ACCOUNT,
            probe::PROBE_MISSING_KEY,
        ));
    }

    let mut seen_limits = BTreeSet::new();
    let mut limits = Vec::new();
    for l in &flows.limits {
        if limits.len() >= MAX_PROBED_LIMITS {
            break;
        }
        if seen_limits.insert((l.account, l.key_id, l.token)) {
            limits.push(probe::TargetLimit {
                account: l.account,
                key_id: l.key_id,
                token: l.token,
                stored_key: l.key_after.as_ref().and_then(StoredKey::as_valid).cloned(),
                stored_limit: l.after.clone(),
            });
        }
    }

    // Ensure at least one limit probe runs on every step touching the keychain.
    if limits.len() < MAX_PROBED_LIMITS {
        let (account, key_id) = flows
            .keys
            .first()
            .map_or((probe::PROBE_ACCOUNT, probe::PROBE_MISSING_KEY), |k| {
                (k.account, k.key_id)
            });
        if seen_limits.insert((account, key_id, PATH_USD_ADDRESS)) {
            let stored_key = reader
                .sload(
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    kc.keys[account][key_id].expiry.slot(),
                )
                .and_then(|w| StoredKey::decode(w).as_valid().cloned());
            let stored_limit = read_limit_now(reader, &kc, account, key_id, PATH_USD_ADDRESS);
            limits.push(probe::TargetLimit {
                account,
                key_id,
                token: PATH_USD_ADDRESS,
                stored_key,
                stored_limit,
            });
        }
    }

    let zero_key_account = flows
        .keys
        .first()
        .map_or(probe::PROBE_ACCOUNT, |k| k.account);

    probe::At {
        timestamp,
        zero_key_account,
        keys,
        limits,
    }
}

fn probe_at_snapshot<R: Reader>(reader: &mut R, timestamp: u64) -> probe::At {
    let kc = AccountKeychain::new();
    let target_key = read_target_key(reader, &kc, probe::PROBE_ACCOUNT, probe::PROBE_MISSING_KEY);
    let stored_limit = read_limit_now(
        reader,
        &kc,
        probe::PROBE_ACCOUNT,
        probe::PROBE_MISSING_KEY,
        PATH_USD_ADDRESS,
    );
    probe::At {
        timestamp,
        zero_key_account: probe::PROBE_ACCOUNT,
        limits: vec![probe::TargetLimit {
            account: probe::PROBE_ACCOUNT,
            key_id: probe::PROBE_MISSING_KEY,
            token: PATH_USD_ADDRESS,
            stored_key: target_key.stored.clone(),
            stored_limit,
        }],
        keys: vec![target_key],
    }
}

fn read_target_key<R: Reader>(
    reader: &mut R,
    kc: &AccountKeychain,
    account: Address,
    key_id: Address,
) -> probe::TargetKey {
    let stored = reader
        .sload(
            ACCOUNT_KEYCHAIN_ADDRESS,
            kc.keys[account][key_id].expiry.slot(),
        )
        .and_then(|w| StoredKey::decode(w).as_valid().cloned());
    let limit_key = AccountKeychain::spending_limit_key(account, key_id);
    let is_scoped = reader.read(&kc.key_scopes[limit_key].is_scoped);
    probe::TargetKey {
        account,
        key_id,
        stored,
        is_scoped,
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;
    use crate::Report;

    fn fired(flows: &Flows, hardfork: TempoHardfork) -> Vec<String> {
        let mut report = Report::default();
        report.run(FLOW_CHECKS, flows, Some(&hardfork));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn base_flows() -> Flows {
        Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec: TempoHardfork::T14,
            keys: Vec::new(),
            limits: Vec::new(),
            witnesses: Vec::new(),
            calls: Vec::new(),
        }
    }

    fn active_key(expiry: u64, enforce_limits: bool) -> StoredKey {
        StoredKey::Valid(AuthorizedKey {
            signature_type: StoredSignatureType::P256,
            expiry,
            enforce_limits,
            is_revoked: false,
            is_admin: false,
        })
    }

    #[test]
    fn key_lifecycle_catches_zero_key_unrevocation_expiry_and_sig_type() {
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);

        // Zero key ID is forbidden.
        let zero_key = Flows {
            keys: vec![KeyFlow {
                account,
                key_id: Address::ZERO,
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey::default())),
                after: Some(active_key(2_000, false)),
                authorized: vec![AuthorizedEvent {
                    order: 0,
                    signature_type: 1,
                    expiry: 2_000,
                }],
                admin_authorized: 0,
                revoked: Vec::new(),
                limit_updated: false,
            }],
            ..base_flows()
        };
        assert_eq!(
            fired(&zero_key, TempoHardfork::T14),
            vec![KEY_LIFECYCLE, KEY_EVENTS]
        );

        // Revoked key can never be un-revoked.
        let unrevoked = Flows {
            keys: vec![KeyFlow {
                account,
                key_id,
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey {
                    is_revoked: true,
                    ..Default::default()
                })),
                after: Some(active_key(2_000, false)),
                authorized: vec![AuthorizedEvent {
                    order: 0,
                    signature_type: 1,
                    expiry: 2_000,
                }],
                admin_authorized: 0,
                revoked: Vec::new(),
                limit_updated: false,
            }],
            ..base_flows()
        };
        assert_eq!(
            fired(&unrevoked, TempoHardfork::T14),
            vec![KEY_LIFECYCLE, KEY_EVENTS]
        );

        // Newly authorized key with expiry == timestamp is rejected on T0+.
        let past_expiry = Flows {
            keys: vec![KeyFlow {
                account,
                key_id,
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey::default())),
                after: Some(active_key(1_000, false)),
                authorized: vec![AuthorizedEvent {
                    order: 0,
                    signature_type: 1,
                    expiry: 1_000,
                }],
                admin_authorized: 0,
                revoked: Vec::new(),
                limit_updated: false,
            }],
            ..base_flows()
        };
        assert_eq!(fired(&past_expiry, TempoHardfork::T14), vec![KEY_LIFECYCLE]);

        // ConfigurableAccount signature type is rejected before T14.
        let pre_t14_ca = Flows {
            spec: TempoHardfork::T13,
            keys: vec![KeyFlow {
                account,
                key_id,
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey::default())),
                after: Some(StoredKey::Valid(AuthorizedKey {
                    signature_type: StoredSignatureType::ConfigurableAccount,
                    expiry: 2_000,
                    enforce_limits: false,
                    is_revoked: false,
                    is_admin: false,
                })),
                authorized: vec![AuthorizedEvent {
                    order: 0,
                    signature_type: 3,
                    expiry: 2_000,
                }],
                admin_authorized: 0,
                revoked: Vec::new(),
                limit_updated: false,
            }],
            ..base_flows()
        };
        assert_eq!(fired(&pre_t14_ca, TempoHardfork::T13), vec![KEY_LIFECYCLE]);
    }

    #[test]
    fn key_events_and_witness_enforce_strict_matching() {
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let witness = B256::repeat_byte(0x33);

        // Valid authorize + revoke in same tx holds.
        let auth_then_revoke = Flows {
            keys: vec![KeyFlow {
                account,
                key_id,
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey::default())),
                after: Some(StoredKey::Valid(AuthorizedKey {
                    is_revoked: true,
                    ..Default::default()
                })),
                authorized: vec![AuthorizedEvent {
                    order: 0,
                    signature_type: 1,
                    expiry: 2_000,
                }],
                admin_authorized: 0,
                revoked: vec![1],
                limit_updated: false,
            }],
            witnesses: vec![WitnessFlow {
                account,
                witness,
                burned: Some(Change {
                    before: false,
                    after: true,
                }),
                event_emitted: true,
            }],
            ..base_flows()
        };
        assert_eq!(
            fired(&auth_then_revoke, TempoHardfork::T14),
            Vec::<String>::new()
        );

        // Unburning a witness is broken.
        let unburned = Flows {
            witnesses: vec![WitnessFlow {
                account,
                witness,
                burned: Some(Change {
                    before: true,
                    after: false,
                }),
                event_emitted: false,
            }],
            ..base_flows()
        };
        assert_eq!(fired(&unburned, TempoHardfork::T14), vec![WITNESS]);
    }

    #[test_case(TempoHardfork::T14, false, true, true, vec![] ; "t14_legacy_admin_demoted_on_limit_update")]
    #[test_case(TempoHardfork::T13, false, true, true, vec![KEY_LIFECYCLE] ; "pre_t14_admin_demotion_broken")]
    #[test_case(TempoHardfork::T14, true, true, true, vec![KEY_LIFECYCLE] ; "t14_admin_retained_with_limits_broken")]
    #[test_case(TempoHardfork::T14, false, false, false, vec![KEY_LIFECYCLE] ; "t14_admin_cleared_without_limits_broken")]
    fn legacy_admin_key_limit_update_transitions(
        spec: TempoHardfork,
        after_is_admin: bool,
        after_enforce_limits: bool,
        limit_updated: bool,
        expected: Vec<&str>,
    ) {
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let flows = Flows {
            spec,
            keys: vec![KeyFlow {
                account,
                key_id,
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey {
                    signature_type: StoredSignatureType::P256,
                    expiry: u64::MAX,
                    enforce_limits: false,
                    is_revoked: false,
                    is_admin: true,
                })),
                after: Some(StoredKey::Valid(AuthorizedKey {
                    signature_type: StoredSignatureType::P256,
                    expiry: u64::MAX,
                    enforce_limits: after_enforce_limits,
                    is_revoked: false,
                    is_admin: after_is_admin,
                })),
                authorized: Vec::new(),
                admin_authorized: 0,
                revoked: Vec::new(),
                limit_updated,
            }],
            ..base_flows()
        };
        let expected: Vec<String> = expected.into_iter().map(str::to_string).collect();
        assert_eq!(fired(&flows, spec), expected);
    }

    #[test]
    fn repeated_key_authorization_breaks() {
        let flows = Flows {
            keys: vec![KeyFlow {
                account: Address::repeat_byte(0x11),
                key_id: Address::repeat_byte(0x22),
                written: true,
                before: Some(StoredKey::Valid(AuthorizedKey::default())),
                after: Some(active_key(2_000, false)),
                authorized: (0..2)
                    .map(|order| AuthorizedEvent {
                        order,
                        signature_type: StoredSignatureType::P256 as u8,
                        expiry: 2_000,
                    })
                    .collect(),
                admin_authorized: 0,
                revoked: vec![],
                limit_updated: false,
            }],
            ..base_flows()
        };
        assert_eq!(fired(&flows, flows.spec), vec![KEY_EVENTS]);
    }
}

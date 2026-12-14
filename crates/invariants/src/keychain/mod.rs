//! The account keychain: the access key that signed a committed transaction, judged against its
//! row and spending limits around the transaction, and the key authorization it carried.

use std::{fmt, sync::Arc};

use alloy_primitives::{Address, U256};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    IAccountKeychain::{AccessKeySpend, SpendingLimitUpdated},
};
use tempo_precompiles::{
    account_keychain::{
        AccountKeychain, AuthorizedKey, SpendingLimitState, SpendingLimitStateHandler, slots,
    },
    storage::{LayoutCtx, Slot, StorableType as _, StorageKey as _},
};
use tempo_primitives::TempoTxEnvelope;

use crate::{
    Change, TempoEvmKind, Tx, TxWrite,
    configurable_account::Role,
    fee_amm,
    model::{Reader, Scope, around},
    storage::Diff,
};

pub mod authorization;
mod checks;

pub use checks::{CHECKS, EXPIRED, FEE_REFUND, REVOKED, SPEND_LIMIT};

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

/// What a limit of `period` storing `stored` lets its key spend: a periodic limit stores a
/// spent-down period as `U256::MAX`, so that its row stays distinguishable from an unset one.
fn remaining(stored: U256, period: u64) -> U256 {
    if period != 0 && stored == U256::MAX {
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

/// Checks the access key that signed the step's transaction and the key authorization it
/// carries, if any.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    let Some(tx) = diff.ran.tx() else {
        return;
    };
    let TempoTxEnvelope::AA(aa) = tx.inner() else {
        return;
    };
    if !reader.is_precompile(&ACCOUNT_KEYCHAIN_ADDRESS) {
        return;
    }
    let account = tx.signer();
    let access_key_id = tx
        .authority
        .keys
        .iter()
        .find(|key| key.role == Role::AccessKey)
        .map(|key| key.account);
    let access_key = match access_key_id {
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

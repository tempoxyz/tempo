//! Configurable account invariants (TIP-1107, TIP-1111, TIP-1113).

use std::{fmt, ops::Deref};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY};
use alloy_sol_types::SolEvent;
use invariants_core::{check, ensure};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS,
    IAccountKeychain::{AdminKeyAuthorized, KeyAuthorized, KeyRevoked, SpendingLimitUpdated},
};
use tempo_primitives::is_tip20_prefix;

use super::{
    AccountUpgraded, Commitments, ConfigurableAccountConfig, ConfigurableAccountConfigUpdated, Key,
    LeafChange, Leaves, Quorum, Role, Signatures,
    spec::{self, CONFIGURABLE_KEY_TYPE, MARKER_CODE_HASH, MAX_APPROVAL_BYTES, MAX_APPROVALS},
};
use crate::{Check, Checked, Ran, Step, StepChecked, TempoHardfork, Tx, Verdict};

/// The configurable account precompile's views answer. Counted by runners, not judged here.
pub const VIEW: &str = "TEMPO-ACCOUNT-VIEW";

/// The keychain and configurable account views the signature checks read answer. Counted by
/// runners, not judged here.
pub const SIGNATURE_VIEW: &str = "TEMPO-ACCOUNT-SIGNATURE-VIEW";

/// Checks of a transaction's signatures alone. They read no account state, so they hold on every
/// chain that executes Tempo transactions, a zone's included.
pub const TX_CHECKS: &[Check<Tx>] = &[
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L338>
    check! {
        id: "TEMPO-ACCOUNT-SENDER-QUORUM",
        doc: "The transaction's own configurable signature names its sender.",
        tip: "TIP-1107",
        over: |tx: &Tx| tx.authority.quorums.iter().filter(|q| q.role == Role::Sender),
        judge: |tx, q| {
            ensure!(q.account == tx.sender, "authorizes a transaction from {}", tx.sender)
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L177>
    check! {
        id: "TEMPO-ACCOUNT-GRANT-TYPE",
        doc: "An access key using a grant made in the same transaction signs as the grant's key type.",
        tip: "TIP-1111",
        since: TempoHardfork::T14,
        over: |tx: &Tx| {
            tx.authority
                .grant
                .filter(|grant| tx.authority.access_keys().any(|(key, _)| key == grant.key_id))
                .map(|grant| grant.key_id)
        },
        judge: |tx, _| {
            let grant = tx.authority.grant?;
            ensure!(
                tx.authority.access_key_type == Some(grant.key_type),
                "signs as key type {:?} under its same-transaction grant of key type {}",
                tx.authority.access_key_type,
                grant.key_type
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/be1afa64ce7582c8ed7dc9fffa932e141c1b0c3b/tips/tip-1107.md#L519>
    check! {
        id: "TEMPO-ACCOUNT-QUORUM-WEIGHT",
        doc: "Approvals are ascending owners that reach the threshold and fall below it without any one.",
        tip: "TIP-1107",
        over: |tx: &Tx| tx.authority.quorums.iter(),
        judge: |_, q| Some(quorum_weight(q).map_or(Verdict::Holds, Verdict::Broken)),
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L521>
    check! {
        id: "TEMPO-ACCOUNT-APPROVAL-BOUNDS",
        doc: "1 to 8 approvals, each at most 2,049 bytes.",
        tip: "TIP-1107",
        over: |tx: &Tx| tx.authority.quorums.iter(),
        judge: |_, q| {
            let count = q.approvals.len();
            let largest = q.approvals.iter().map(|a| a.len).max().unwrap_or(0);
            ensure!(
                (1..=MAX_APPROVALS).contains(&count) && largest <= MAX_APPROVAL_BYTES,
                "carries {count} approvals, the largest {largest} bytes"
            )
        },
    },
];

/// Checks of a step against its signatures and events.
pub const STEP_CHECKS: &[Check<AccountStep>] = &[
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L508>
    check! {
        id: "TEMPO-ACCOUNT-COMMITMENT-KEPT",
        doc: "A commitment is never cleared.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let (pre, post) = commitments(s, account)?;
            if pre.is_zero() {
                return None;
            }
            ensure!(!post.is_zero(), "commitment {pre} cleared")
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L508>
    check! {
        id: "TEMPO-ACCOUNT-COMMITMENT-BY-SELF",
        doc: "Only registration, the account's own owner update or its migration changes its commitment.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let (pre, post) = commitments(s, account)?;
            let tx = s.ran.tx()?;
            if pre == post {
                return None;
            }
            let registered = pre.is_zero()
                && tx
                    .authority
                    .quorums_of(**account)
                    .any(|q| q.config.version == 0);
            let own = tx.sender == **account && !own_writes(s, **account).is_empty();
            ensure!(
                registered || own,
                "commitment {pre} -> {post} in a transaction from {} that neither registers,                  updates nor migrates it",
                tx.sender
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L465>
    check! {
        id: "TEMPO-ACCOUNT-COMMITMENT-EVENT",
        doc: "A changed commitment is announced, registration included.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let (pre, post) = commitments(s, account)?;
            if pre == post {
                return None;
            }
            let precompile = s.post.precompile;
            let upgraded = s
                .events::<AccountUpgraded>(precompile)
                .iter()
                .any(|e| e.account == **account && e.commitment == post);
            let updated = s
                .events::<ConfigurableAccountConfigUpdated>(precompile)
                .iter()
                .any(|e| e.account == **account);
            ensure!(
                upgraded || updated,
                "commitment {pre} -> {post} without an event announcing it"
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L509-L510>
    check! {
        id: "TEMPO-ACCOUNT-COMMITMENT-HASH",
        doc: "The commitment is the hash of the configuration that wrote it.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let (pre, post) = commitments(s, account)?;
            if pre == post {
                return None;
            }
            // A change no event announces is judged by COMMITMENT-EVENT.
            let written = configs_written(s, s.post.precompile, **account).last()?.clone();
            let want = spec::commitment(&written);
            ensure!(
                want == Some(post),
                "commitment {pre} -> {post}, the configuration written (version {}) hashes to {}",
                written.version,
                want.map_or_else(|| "nothing".to_string(), |want| want.to_string())
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L505>
    check! {
        id: "TEMPO-ACCOUNT-SIGNER-REGISTERED",
        doc: "Every configurable signer has a commitment afterwards.",
        tip: "TIP-1107",
        over: |step: &AccountStep| quorums(step),
        judge: |s, q| {
            let post = s.post.of.get(&q.account)?;
            ensure!(!post.is_zero(), "has no commitment after the transaction")
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L519>
    check! {
        id: "TEMPO-ACCOUNT-QUORUM-COMMITMENT",
        doc: "A quorum matches its account's commitment, or derives its address.",
        tip: "TIP-1107",
        over: |step: &AccountStep| quorums(step),
        judge: |s, q| {
            let pre = *s.pre.of.get(&q.account)?;
            let config = &q.config;
            if !pre.is_zero() {
                let hash = spec::commitment(config);
                return ensure!(
                    hash == Some(pre),
                    "carries a configuration hashing to {hash:?}, the commitment is {pre}"
                );
            }
            let derived = spec::derived_address(config);
            let listed = config.owners.iter().any(|o| o.owner == q.account);
            // Without a later owner update, registration stores the configuration that signed.
            let stored = s
                .post
                .of
                .get(&q.account)
                .filter(|_| own_writes(s, q.account).is_empty());
            let other = stored.filter(|post| spec::commitment(config) != Some(**post));
            ensure!(
                config.version == 0 && derived == Some(q.account) && !listed && other.is_none(),
                "registers with a version-{} configuration deriving {derived:?}{}{}",
                config.version,
                if listed { " that lists the account as an owner" } else { "" },
                other.map_or_else(String::new, |post| format!(", storing commitment {post}"))
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L526>
    check! {
        id: "TEMPO-ACCOUNT-UPDATE-QUORUM",
        doc: "Owner updates are signed directly by the account's quorum.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let updates = updates_of(s, **account)?;
            if updates.is_empty() {
                return None;
            }
            let tx = s.ran.tx()?;
            let direct = tx
                .authority
                .quorums_of(**account)
                .any(|q| q.role == Role::Sender);
            ensure!(
                direct && tx.sender == **account,
                "updated {} times in a transaction from {} its quorum did not sign directly",
                updates.len(),
                tx.sender
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L527>
    check! {
        id: "TEMPO-ACCOUNT-UPDATE-VERSION",
        doc: "Each owner update keeps the salt and bumps the version by one.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let updates = updates_of(s, **account)?;
            let signed = s
                .ran
                .tx()?
                .authority
                .quorums_of(**account)
                .find(|q| q.role == Role::Sender)?;
            let first = updates.first()?;
            let mut previous = (signed.config.salt, signed.config.version);
            for update in &updates {
                let want = previous.1.checked_add(1);
                if update.salt != previous.0 || Some(update.version) != want {
                    return Some(Verdict::Broken(format!(
                        "updated to salt {} version {} from salt {} version {} (first update to \
                         version {})",
                        update.salt, update.version, previous.0, previous.1, first.version
                    )));
                }
                previous = (update.salt, update.version);
            }
            Some(Verdict::Holds)
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1113.md#L65-L71>
    check! {
        id: "TEMPO-ACCOUNT-UPGRADE-ROOT",
        doc: "Migration is signed by the sender's own original key, without an authorization list.",
        tip: "TIP-1113",
        over: |step: &AccountStep| upgrades(step),
        judge: |s, e| {
            let tx = s.ran.tx()?;
            let root = Key {
                role: Role::Sender,
                account: e.account,
            };
            ensure!(
                tx.sender == e.account
                    && tx.authority.keys.contains(&root)
                    && !tx.authority.authorization_list,
                "in a transaction from {} signed by {:?}, {:?}{}",
                tx.sender,
                tx.authority.keys,
                tx.authority.quorums.iter().map(ToString::to_string).collect::<Vec<_>>(),
                if tx.authority.authorization_list { ", with an authorization list" } else { "" }
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1113.md#L260>
    check! {
        id: "TEMPO-ACCOUNT-UPGRADE-FRESH",
        doc: "Only an account without a commitment migrates.",
        tip: "TIP-1113",
        over: |step: &AccountStep| upgrades(step),
        judge: |s, e| {
            let pre = s.pre.of.get(&e.account)?;
            ensure!(pre.is_zero(), "already had commitment {pre}")
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1113.md#L260>
    check! {
        id: "TEMPO-ACCOUNT-UPGRADE-CONFIG",
        doc: "Migration stores the version-1 configuration's hash under the upgrade salt.",
        tip: "TIP-1113",
        over: |step: &AccountStep| upgrades(step),
        judge: |s, e| {
            let post = s.post.of.get(&e.account)?;
            let config = ConfigurableAccountConfig {
                salt: e.salt,
                version: 1,
                threshold: e.threshold,
                owners: e.owners.clone(),
            };
            let want = spec::commitment(&config);
            ensure!(
                e.salt == spec::upgrade_salt(e.account)
                    && want == Some(e.commitment)
                    && *post == e.commitment,
                "salt {}, event commitment {}, stored {post}, the version-1 configuration hashes \
                 to {want:?}",
                e.salt,
                e.commitment
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1113.md#L264>
    check! {
        id: "TEMPO-ACCOUNT-ROOT-KEY-RETIRED",
        doc: "An ordinary signature is never authority for an account with a commitment.",
        tip: "TIP-1113",
        since: TempoHardfork::T14,
        over: |step: &AccountStep| {
            step.ran
                .tx()
                .into_iter()
                .flat_map(|tx| tx.authority.keys.iter())
        },
        judge: |s, key| {
            let pre = s.pre.of.get(&key.account)?;
            ensure!(pre.is_zero(), "signed with an ordinary key, its commitment is {pre}")
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L528>
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1113.md#L261>
    check! {
        id: "TEMPO-ACCOUNT-FAILED-ROLLBACK",
        doc: "A failed transaction keeps no owner update or migration, only registration.",
        tip: "TIP-1107",
        over: |step: &AccountStep| step.post.of.keys(),
        judge: |s, account| {
            let tx = s.ran.tx()?;
            if tx.success {
                return None;
            }
            let (pre, post) = commitments(s, account)?;
            let writes = own_writes(s, **account).len();
            let registered = pre.is_zero()
                && tx.authority.quorums_of(**account).any(|q| {
                    q.config.version == 0 && spec::commitment(&q.config) == Some(post)
                });
            ensure!(
                writes == 0 && (pre == post || registered),
                "failed, yet commitment {pre} -> {post} with {writes} updates or migrations kept"
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L501>
    check! {
        id: "TEMPO-ACCOUNT-DERIVED-ADDRESS",
        doc: "A registering account's address is outside the reserved address spaces.",
        tip: "TIP-1107",
        over: |step: &AccountStep| {
            quorums(step)
                .filter(|q| q.config.version == 0)
                .filter(|q| step.pre.of.get(&q.account).is_some_and(|c| c.is_zero()))
        },
        judge: |_, q| {
            Some(match spec::reserved(q.account) {
                None => Verdict::Holds,
                Some(space) => Verdict::Broken(format!("registers at {space}")),
            })
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L184>
    check! {
        id: "TEMPO-ACCOUNT-ACCESS-KEY-TYPE",
        doc: "An access key signs as the key type its grant stores, except that a configurable signature may use an ordinary grant whose key ID already has a commitment.",
        tip: "TIP-1111",
        since: TempoHardfork::T14,
        over: |step: &AccountStep| {
            step.ran.tx().into_iter().map(|tx| tx.sender)
        },
        judge: |s, sender| {
            let tx = s.ran.tx()?;
            let inline = tx.authority.grant.map(|g| g.key_id);
            let mut judged = false;
            for (key, configurable) in tx.authority.access_keys() {
                // A grant made in the same transaction is judged by TEMPO-ACCOUNT-GRANT-TYPE.
                if inline == Some(key) {
                    continue;
                }
                let Some(info) = s.pre.keys.get(&(*sender, key)) else {
                    continue;
                };
                if info.keyId != key || info.isRevoked {
                    continue;
                }
                let stored = info.signatureType as u8;
                let ok = if configurable {
                    let Some(commitment) = s.pre.of.get(&key) else {
                        continue;
                    };
                    stored == CONFIGURABLE_KEY_TYPE || !commitment.is_zero()
                } else {
                    tx.authority.access_key_type == Some(stored)
                };
                if !ok {
                    return Some(Verdict::Broken(format!(
                        "access key {key} signs as key type {:?} under a grant of key type {stored}",
                        tx.authority.access_key_type
                    )));
                }
                judged = true;
            }
            judged.then_some(Verdict::Holds)
        },
    },
];

/// Checks of a step's signatures against the admin keys the keychain stored, and of the
/// configurations they carry or the step announced. They read no commitments, so they hold on a
/// zone too, which mirrors Tempo's commitments rather than keeping its own.
pub const SIGNATURE_CHECKS: &[Check<SignatureStep>] = &[
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L522>
    check! {
        id: "TEMPO-ACCOUNT-CONFIG-RULES",
        doc: "Every carried or announced configuration passes the configuration rules.",
        tip: "TIP-1107",
        over: |step: &SignatureStep| configured(step),
        judge: |s, account| {
            let quorums = s
                .ran
                .tx()
                .into_iter()
                .flat_map(|tx| tx.authority.quorums_of(*account))
                .map(|q| q.config.clone());
            let mut configs = quorums.chain(configs_written(s, CONFIGURABLE_ACCOUNT_ADDRESS, *account)).peekable();
            configs.peek()?;
            let broken = configs.find_map(|c| {
                spec::broken_rule(c.threshold, &c.owners).map(|rule| (c.version, rule))
            });
            Some(match broken {
                None => Verdict::Holds,
                Some((version, rule)) => {
                    Verdict::Broken(format!("its configuration at version {version}: {rule}"))
                }
            })
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L178>
    check! {
        id: "TEMPO-ACCOUNT-FORK-GATED",
        doc: "Before T14, no configurable signatures or key-type-3 grants.",
        tip: "TIP-1111",
        until: TempoHardfork::T14,
        over: |step: &SignatureStep| {
            step.ran.tx().into_iter().map(|tx| tx.sender)
        },
        judge: |s, _| {
            let authority = &s.ran.tx()?.authority;
            let grant = authority.grant.map(|g| g.key_type);
            let granted = s
                .events::<KeyAuthorized>(ACCOUNT_KEYCHAIN_ADDRESS)
                .into_iter()
                .filter(|e| e.signatureType == CONFIGURABLE_KEY_TYPE)
                .count();
            ensure!(
                authority.quorums.is_empty() && grant != Some(CONFIGURABLE_KEY_TYPE) && granted == 0,
                "before T14 carries {} configurable-account signatures, grant key type {grant:?}, \
                 {granted} key-type-3 grants",
                authority.quorums.len()
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L61>
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L175>
    check! {
        id: "TEMPO-ACCOUNT-GRANT-SIGNER",
        doc: "An inline grant is signed by its parent's own key or quorum, or by an admin key the parent already had that also signs the transaction.",
        tip: "TIP-1111",
        since: TempoHardfork::T14,
        over: |step: &SignatureStep| {
            step.ran
                .tx()
                .into_iter()
                .filter(|tx| tx.authority.grant.is_some())
                .map(|tx| tx.sender)
        },
        judge: |s, sender| {
            let tx = s.ran.tx()?;
            let signers: Vec<Address> = tx.authority.key_authorization_signers().collect();
            if signers.is_empty() {
                return Some(Verdict::Broken(
                    "carries a grant whose signature recovers to no signer".to_string(),
                ));
            }
            let mut unknown = false;
            for signer in signers {
                if signer == *sender {
                    continue;
                }
                let by_quorum = tx
                    .authority
                    .quorums
                    .iter()
                    .any(|q| q.role == Role::KeyAuthorization && q.account == signer);
                let signs_tx = tx.authority.keys.contains(&Key {
                    role: Role::AccessKey,
                    account: signer,
                });
                if by_quorum || !signs_tx {
                    return Some(Verdict::Broken(format!(
                        "grant signed by {signer}, not the parent or its acting admin key"
                    )));
                }
                match s.pre.admins.get(&(*sender, signer)) {
                    Some(true) => {}
                    Some(false) => {
                        return Some(Verdict::Broken(format!(
                            "grant signed by {signer}, not an admin key"
                        )));
                    }
                    None => unknown = true,
                }
            }
            (!unknown).then_some(Verdict::Holds)
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L175-L176>
    check! {
        id: "TEMPO-ACCOUNT-GRANT-AUTHORITY",
        doc: "Grants change only in the parent's own transactions, by its key or quorum, and never as an admin key.",
        tip: "TIP-1111",
        since: TempoHardfork::T15,
        over: |step: &SignatureStep| grant_changes(step),
        judge: |s, change| grant_authority(s, change, false),
    },
    // Before T15 the keychain took an access key registered under the account's own address
    // for the implicit root key when deciding who may administer keys.
    check! {
        id: "TEMPO-ACCOUNT-GRANT-AUTHORITY-T14",
        doc: "Before T15, grants change only in the parent's own transactions, by its key, quorum or an access key with its own address, and never as an admin key.",
        tip: "TIP-1111",
        since: TempoHardfork::T14,
        until: TempoHardfork::T15,
        over: |step: &SignatureStep| grant_changes(step),
        judge: |s, change| grant_authority(s, change, true),
    },
];

/// Checks of the delegates a transaction's key-type-3 grants name.
pub const DELEGATE_CHECKS: &[Check<Leaves>] = &[
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1111.md#L177>
    check! {
        id: "TEMPO-ACCOUNT-GRANT-DELEGATE",
        doc: "A key-type-3 grant names a delegate other than the parent, outside the reserved spaces, without other code.",
        tip: "TIP-1111",
        over: |l: &Leaves| l.delegates.iter(),
        judge: |l, grant| {
            let delegate = &grant.delegate;
            let LeafChange { before, after } = *l.of.get(delegate)?;
            let eligible = |hash| hash == KECCAK256_EMPTY || hash == MARKER_CODE_HASH;
            // An authorization list runs before the calls and may clear the delegate's code first.
            let cleared = l.tx.authority.authorization_list && eligible(after.code_hash);
            let reserved = spec::reserved(*delegate);
            ensure!(
                *delegate != grant.parent
                    && reserved.is_none()
                    && (eligible(before.code_hash) || cleared),
                "granted by {} to a delegate with code hash {}{}",
                grant.parent,
                before.code_hash,
                reserved.map_or_else(String::new, |space| format!(" at {space}"))
            )
        },
    },
];

/// A transaction's effect on the leaves of the accounts it changed or named.
pub const LEAF_CHECKS: &[Check<Leaves>] = &[
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L513>
    check! {
        id: "TEMPO-ACCOUNT-MARKER",
        doc: "An account with a commitment has the 0xef marker as code.",
        tip: "TIP-1107",
        over: |l: &Leaves| l.of.keys(),
        judge: |l, account| {
            let post = l.of.get(*account)?.after;
            if post.commitment.is_zero() {
                return None;
            }
            ensure!(
                post.code_hash == MARKER_CODE_HASH,
                "has commitment {} and code hash {}",
                post.commitment,
                post.code_hash
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L514>
    check! {
        id: "TEMPO-ACCOUNT-MARKER-INSTALL",
        doc: "Only registration and migration install the marker.",
        tip: "TIP-1107",
        over: |l: &Leaves| l.of.keys(),
        judge: |l, account| {
            let LeafChange {
                before: pre,
                after: post,
            } = *l.of.get(*account)?;
            let installed = pre.code_hash != MARKER_CODE_HASH && post.code_hash == MARKER_CODE_HASH;
            if !installed || is_tip20_prefix(**account) {
                return None;
            }
            ensure!(
                pre.code_hash == KECCAK256_EMPTY
                    && pre.commitment.is_zero()
                    && !post.commitment.is_zero(),
                "marker installed over code hash {} with commitment {} -> {}",
                pre.code_hash,
                pre.commitment,
                post.commitment
            )
        },
    },
    // <https://github.com/tempoxyz/tempo/blob/84040258b7d8696ff7c84cfb9622c5841e515bd4/tips/tip-1107.md#L514>
    check! {
        id: "TEMPO-ACCOUNT-MARKER-KEPT",
        doc: "Nothing changes or clears the marker.",
        tip: "TIP-1107",
        over: |l: &Leaves| l.of.keys(),
        judge: |l, account| {
            let LeafChange { before, after } = *l.of.get(*account)?;
            if before.code_hash != MARKER_CODE_HASH {
                return None;
            }
            ensure!(
                after.code_hash == MARKER_CODE_HASH,
                "marker replaced by code hash {}",
                after.code_hash
            )
        },
    },
];

type AccountStep = Step<Commitments, Ran>;

type SignatureStep = Step<Signatures, Ran>;

/// What a keychain event did to a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantKind {
    Authorized,
    Admin,
    Revoked,
    Limit,
}

/// A grant a keychain event changed.
struct GrantChange {
    kind: GrantKind,
    account: Address,
    key: Address,
    /// The key type an authorization stored.
    key_type: Option<u8>,
}

impl fmt::Display for GrantChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} grant of key {} for {}",
            self.kind, self.key, self.account
        )
    }
}

/// An `AccountUpgraded` event, shown by its account.
struct Upgrade(AccountUpgraded);

impl Deref for Upgrade {
    type Target = AccountUpgraded;

    fn deref(&self) -> &AccountUpgraded {
        &self.0
    }
}

impl fmt::Display for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "migration of {}", self.0.account)
    }
}

/// Commitments are judged only across a step.
impl Checked<TempoHardfork> for Commitments {
    const CHECKS: &'static [Check<Self>] = &[];
}

impl StepChecked<Ran, TempoHardfork> for Commitments {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = STEP_CHECKS;
}

/// Signatures are judged only across a step.
impl Checked<TempoHardfork> for Signatures {
    const CHECKS: &'static [Check<Self>] = &[];
}

impl StepChecked<Ran, TempoHardfork> for Signatures {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = SIGNATURE_CHECKS;
}

impl Checked<TempoHardfork> for Leaves {
    const CHECKS: &'static [Check<Self>] = LEAF_CHECKS;
}

/// `account`'s commitment before and after the step, when both reads answered.
fn commitments(s: &AccountStep, account: &Address) -> Option<(B256, B256)> {
    Some((*s.pre.of.get(account)?, *s.post.of.get(account)?))
}

/// The step's owner updates (version above 0) and migrations of `account`.
fn own_writes(s: &AccountStep, account: Address) -> Vec<u64> {
    let precompile = s.post.precompile;
    let updates = s
        .events::<ConfigurableAccountConfigUpdated>(precompile)
        .into_iter()
        .filter(|e| e.account == account && e.version != 0)
        .map(|e| e.version);
    let upgrades = s
        .events::<AccountUpgraded>(precompile)
        .into_iter()
        .filter(|e| e.account == account)
        .map(|_| 1);
    updates.chain(upgrades).collect()
}

/// The grants the step's keychain events changed.
/// Judges TEMPO-ACCOUNT-GRANT-AUTHORITY. With `self_key_is_root`, an access key whose ID is the
/// sender's own address counts as the root key, as the keychain treated it before T15.
fn grant_authority(
    s: &SignatureStep,
    change: &GrantChange,
    self_key_is_root: bool,
) -> Option<Verdict> {
    let tx = s.ran.tx()?;
    if change.account != tx.sender {
        return Some(Verdict::Broken(format!(
            "changed in a transaction from {}",
            tx.sender
        )));
    }
    if change.kind == GrantKind::Admin {
        return Some(Verdict::Broken("authorized an admin key".to_string()));
    }
    let access_key = |role: Role, key: Address| {
        role == Role::AccessKey && !(self_key_is_root && key == tx.sender)
    };
    let by_access_key = tx
        .authority
        .keys
        .iter()
        .any(|k| access_key(k.role, k.account))
        || tx
            .authority
            .quorums
            .iter()
            .any(|q| access_key(q.role, q.account));
    // Only the one event recording the inline grant itself is exempt.
    let events = grant_changes(s)
        .into_iter()
        .filter(|c| c.kind == GrantKind::Authorized && c.key == change.key)
        .count();
    let inline = change.kind == GrantKind::Authorized
        && events == 1
        && tx
            .authority
            .grant
            .is_some_and(|g| g.key_id == change.key && change.key_type == Some(g.key_type));
    ensure!(
        !by_access_key || inline,
        "changed in a transaction an access key signed"
    )
}

fn grant_changes<M>(step: &Step<M, Ran>) -> Vec<GrantChange> {
    let keychain = ACCOUNT_KEYCHAIN_ADDRESS;
    let change = |kind, account, key| GrantChange {
        kind,
        account,
        key,
        key_type: None,
    };
    let mut changes: Vec<GrantChange> = step
        .events::<KeyAuthorized>(keychain)
        .into_iter()
        .map(|e| GrantChange {
            key_type: Some(e.signatureType),
            ..change(GrantKind::Authorized, e.account, e.publicKey)
        })
        .collect();
    changes.extend(
        step.events::<AdminKeyAuthorized>(keychain)
            .into_iter()
            .map(|e| change(GrantKind::Admin, e.account, e.publicKey)),
    );
    changes.extend(
        step.events::<KeyRevoked>(keychain)
            .into_iter()
            .map(|e| change(GrantKind::Revoked, e.account, e.publicKey)),
    );
    changes.extend(
        step.events::<SpendingLimitUpdated>(keychain)
            .into_iter()
            .map(|e| change(GrantKind::Limit, e.account, e.publicKey)),
    );
    changes
}

/// The accounts the step's quorums sign for or its configuration events name, in order.
fn configured(step: &SignatureStep) -> Vec<Address> {
    let mut accounts: Vec<Address> = quorums_of_step(step).map(|q| q.account).collect();
    accounts.extend(
        step.logs_from(CONFIGURABLE_ACCOUNT_ADDRESS)
            .filter_map(|log| {
                AccountUpgraded::decode_log_data(&log.data)
                    .map(|e| e.account)
                    .or_else(|_| {
                        ConfigurableAccountConfigUpdated::decode_log_data(&log.data)
                            .map(|e| e.account)
                    })
                    .ok()
            }),
    );
    accounts.sort_unstable();
    accounts.dedup();
    accounts
}

/// The quorums of the step's transaction.
fn quorums(step: &AccountStep) -> impl Iterator<Item = &Quorum> {
    quorums_of_step(step)
}

/// The quorums of the step's transaction, whatever its model.
fn quorums_of_step<M>(step: &Step<M, Ran>) -> impl Iterator<Item = &Quorum> {
    step.ran
        .tx()
        .into_iter()
        .flat_map(|tx| tx.authority.quorums.iter())
}

/// The step's `AccountUpgraded` events.
fn upgrades(step: &AccountStep) -> Vec<Upgrade> {
    step.events::<AccountUpgraded>(step.post.precompile)
        .into_iter()
        .map(Upgrade)
        .collect()
}

/// The step's owner-update events for `account`, in order; `None` when its prior commitment is unknown.
fn updates_of(s: &AccountStep, account: Address) -> Option<Vec<ConfigurableAccountConfigUpdated>> {
    // Registration's version-0 event, for an account without a commitment, is not an owner update.
    let unregistered = s.pre.of.get(&account)?.is_zero();
    Some(
        s.events::<ConfigurableAccountConfigUpdated>(s.post.precompile)
            .into_iter()
            .filter(|e| e.account == account && !(unregistered && e.version == 0))
            .collect(),
    )
}

/// The configurations the step's events wrote for `account`, in order.
fn configs_written<M>(
    s: &Step<M, Ran>,
    precompile: Address,
    account: Address,
) -> Vec<ConfigurableAccountConfig> {
    s.logs_from(precompile)
        .filter_map(|log| {
            let (written, config) = match AccountUpgraded::decode_log_data(&log.data) {
                Ok(e) => (
                    e.account,
                    ConfigurableAccountConfig {
                        salt: e.salt,
                        version: 1,
                        threshold: e.threshold,
                        owners: e.owners,
                    },
                ),
                // Not a migration: an owner update, or an event that writes no configuration.
                Err(_) => match ConfigurableAccountConfigUpdated::decode_log_data(&log.data) {
                    Ok(e) => (
                        e.account,
                        ConfigurableAccountConfig {
                            salt: e.salt,
                            version: e.version,
                            threshold: e.threshold,
                            owners: e.owners,
                        },
                    ),
                    Err(_) => return None,
                },
            };
            (written == account).then_some(config)
        })
        .collect()
}

/// Why `q`'s approvals do not make a quorum of its configuration, `None` when they do.
fn quorum_weight(q: &Quorum) -> Option<String> {
    let mut total = 0u32;
    let mut lightest: Option<u32> = None;
    let mut last: Option<Address> = None;
    let threshold = u32::from(q.config.threshold);
    for (index, approval) in q.approvals.iter().enumerate() {
        let Some(owner) = approval.owner else {
            return Some(format!("approval {index} recovers to no signer"));
        };
        if last.is_some_and(|last| last >= owner) {
            return Some(format!(
                "approval {index} by {owner} is out of ascending order"
            ));
        }
        last = Some(owner);
        let Some(weight) = q
            .config
            .owners
            .iter()
            .find(|o| o.owner == owner)
            .map(|o| o.weight)
        else {
            return Some(format!("approval {index} by {owner}, not an owner"));
        };
        if total >= threshold {
            return Some(format!(
                "approval {index} follows the approval that reached threshold {threshold}"
            ));
        }
        total += u32::from(weight);
        lightest = Some(lightest.map_or(u32::from(weight), |l| l.min(u32::from(weight))));
    }
    if total < threshold {
        return Some(format!(
            "approvals weigh {total}, the threshold is {threshold}"
        ));
    }
    let lightest = lightest?;
    (total >= threshold + lightest)
        .then(|| format!("approvals weigh {total}, threshold {threshold} met without {lightest}"))
}

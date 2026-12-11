//! Calls that must succeed: each check judges a call that reverted with the error of the one rule
//! it names, while the state the call ran against shows that rule held. The state is the one
//! before the step, read only where the step left it unchanged, so it is the one the call saw.
//!
//! The rest of the crate checks that nothing succeeds that should not; these check the converse,
//! for the rules TIP-1166 (channel reserve vouchers) and TIP-1111/TIP-1113 (configurable account
//! updates and migration) state precisely enough to decide from state alone.

use std::fmt;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, aliases::U96, keccak256};
use invariants_core::{Outcome, check, ensure};
use tempo_contracts::precompiles::{
    CONFIGURABLE_ACCOUNT_ADDRESS, ConfigurableAccountError,
    IConfigurableAccount::{updateConfigCall, upgradeAccountCall},
    ITIP20ChannelReserve::{ChannelDescriptor, closeCall, openCall, settleCall, topUpCall},
    TIP20_CHANNEL_RESERVE_ADDRESS, TIP20ChannelReserveError,
};
use tempo_precompiles::{
    configurable_account::{config, valid_account},
    storage::StorageKey,
    tip20_channel_reserve::{slots, voucher_digest},
};
use tempo_primitives::transaction::{
    ConfigurableAccountConfig, TempoSignature,
    configurable_account::CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN,
};

use crate::{
    Check, TempoHardfork,
    channel_reserve::State,
    model::{Reader, Scope},
    storage::Diff,
};

/// The reverted calls a step made whose rule's inputs the step left unchanged.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The step's hardfork.
    pub spec: Option<TempoHardfork>,
    pub opens: Vec<RefusedOpen>,
    pub top_ups: Vec<RefusedTopUp>,
    pub vouchers: Vec<RefusedVoucher>,
    pub updates: Vec<RefusedUpdate>,
    pub upgrades: Vec<RefusedUpgrade>,
}

impl Refused {
    fn is_empty(&self) -> bool {
        self.opens.is_empty()
            && self.top_ups.is_empty()
            && self.vouchers.is_empty()
            && self.updates.is_empty()
            && self.upgrades.is_empty()
    }
}

/// An `open` that reverted with `SaltNotSignerCommitment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedOpen {
    pub signer: Address,
    pub salt: B256,
    /// The signer's configuration commitment, which the step left unchanged.
    pub commitment: B256,
}

impl fmt::Display for RefusedOpen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "open with signer {} and salt {}", self.signer, self.salt)
    }
}

/// A nonzero `topUp` that reverted with `SignerConfigChanged` or `RootKeyRetired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedTopUp {
    pub id: B256,
    pub signer: Address,
    /// The salt if the channel was opened with a commitment, else zero.
    pub opening: B256,
    /// The signer's configuration commitment, which the step left unchanged.
    pub current: B256,
}

impl fmt::Display for RefusedTopUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "topUp of channel {} (signer {})", self.id, self.signer)
    }
}

/// A `settle` or `close` whose voucher the reserve refused with `InvalidSignature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedVoucher {
    pub id: B256,
    pub method: &'static str,
    pub signer: Address,
    /// The salt if the channel was opened with a commitment, else zero.
    pub opening: B256,
    /// The EIP-712 digest the voucher signs.
    pub digest: B256,
    pub signature: Bytes,
}

impl fmt::Display for RefusedVoucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} on channel {} (signer {})",
            self.method, self.id, self.signer
        )
    }
}

impl RefusedVoucher {
    /// Why TIP-1166's voucher table accepts the voucher, `None` when it does not.
    pub fn accepted(&self, spec: TempoHardfork) -> Option<&'static str> {
        match TempoSignature::from_bytes(&self.signature).ok()? {
            TempoSignature::ConfigurableAccount(signature) => {
                let holds = signature.account() == self.signer
                    && valid_account(self.signer, spec)
                    && signature.validate_account_commitment(self.opening).is_ok()
                    && signature.verify_approvals(self.digest).is_ok();
                holds.then_some(if self.opening.is_zero() {
                    "a version-0 configurable account signature deriving the signer"
                } else {
                    "a configurable account signature under the opening commitment"
                })
            }
            TempoSignature::Primitive(signature) => (self.opening.is_zero()
                && signature.recover_signer(&self.digest).ok() == Some(self.signer))
            .then_some("the signer's own signature on a channel opened without a commitment"),
            _ => None,
        }
    }
}

/// An `updateConfig` that reverted with a configuration error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedUpdate {
    pub account: Address,
    pub current: ConfigurableAccountConfig,
    pub next: ConfigurableAccountConfig,
    /// The account's commitment, which the step left unchanged.
    pub stored: B256,
}

impl fmt::Display for RefusedUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "updateConfig of {} from version {}",
            self.account, self.current.version
        )
    }
}

impl RefusedUpdate {
    /// Whether TIP-1111's update rules admit the update: the current configuration is the stored
    /// one, and the next, at the following version, is valid for the account.
    pub fn admitted(&self) -> bool {
        let current = self
            .current
            .commitment_preimage()
            .is_ok_and(|preimage| keccak256(preimage) == self.stored);
        !self.stored.is_zero()
            && current
            && self.current.version < u64::MAX
            && self.next.validate_for_account(self.account).is_ok()
    }
}

/// An `upgradeAccount` that reverted with `AccountHasCode`, `AccountAlreadyConfigurable` or
/// `InvalidConfig`, each raised only once every check before it passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedUpgrade {
    pub account: Address,
    pub error: UpgradeError,
    /// The account's commitment and code hash, which the step left unchanged.
    pub commitment: B256,
    pub code_hash: B256,
    /// The version-1 configuration it asked for, under the upgrade salt.
    pub config: ConfigurableAccountConfig,
}

/// The `upgradeAccount` errors [`RefusedUpgrade`] judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeError {
    AccountHasCode,
    AccountAlreadyConfigurable,
    InvalidConfig,
}

impl fmt::Display for RefusedUpgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "upgradeAccount of {} ({:?})", self.account, self.error)
    }
}

impl RefusedUpgrade {
    /// Whether the condition the error names did not hold.
    pub fn wrongly_refused(&self) -> bool {
        match self.error {
            UpgradeError::AccountHasCode => self.code_hash == KECCAK256_EMPTY,
            UpgradeError::AccountAlreadyConfigurable => self.commitment.is_zero(),
            UpgradeError::InvalidConfig => self.config.validate_for_account(self.account).is_ok(),
        }
    }
}

/// The channel reserve's (TIP-1166).
pub const RESERVE_CHECKS: &[Check<Refused>] = &[
    check! {
        id: "TEMPO-CR-OPEN-LIVE",
        doc: "From T15 an open reverts with SaltNotSignerCommitment only when the signer has a configuration commitment and the salt differs from it.",
        tip: "TIP-1166",
        since: TempoHardfork::T15,
        over: |m: &Refused| m.opens.iter(),
        judge: |_, open| ensure!(
            !open.commitment.is_zero() && open.salt != open.commitment,
            "{open} reverted with SaltNotSignerCommitment while the signer's commitment is {}",
            open.commitment
        ),
    },
    check! {
        id: "TEMPO-CR-TOPUP-LIVE",
        doc: "From T15 a nonzero topUp reverts with SignerConfigChanged or RootKeyRetired only when the signer's configuration commitment differs from the channel's opening commitment.",
        tip: "TIP-1166",
        since: TempoHardfork::T15,
        over: |m: &Refused| m.top_ups.iter(),
        judge: |_, top_up| ensure!(
            top_up.current != top_up.opening,
            "{top_up} was refused while the signer's commitment {} is its opening commitment",
            top_up.current
        ),
    },
    check! {
        id: "TEMPO-CR-VOUCHER-LIVE",
        doc: "From T15 a settle or close refuses a voucher with InvalidSignature only when TIP-1166's voucher table rejects it: a configurable account signature of the signer is accepted under the opening commitment, or at version 0 deriving the signer when there is none, and the signer's own signature only when there is none.",
        tip: "TIP-1166",
        since: TempoHardfork::T15,
        over: |m: &Refused| m.vouchers.iter(),
        judge: |m, voucher| {
            let spec = m.spec?;
            let accepted = voucher.accepted(spec);
            ensure!(
                accepted.is_none(),
                "{voucher} refused {} with InvalidSignature",
                accepted.unwrap_or_default()
            )
        },
    },
];

/// The configurable account precompile's (TIP-1111, TIP-1113).
pub const ACCOUNT_CHECKS: &[Check<Refused>] = &[
    check! {
        id: "TEMPO-ACCOUNT-UPDATE-LIVE",
        doc: "An owner update the account's own quorum authorized reverts with a configuration error only when its current configuration is not the stored one or the next is invalid for the account.",
        tip: "TIP-1111",
        since: TempoHardfork::T14,
        over: |m: &Refused| m.updates.iter(),
        judge: |_, update| ensure!(
            !update.admitted(),
            "{update} reverted though its current configuration is stored and the next is valid"
        ),
    },
    check! {
        id: "TEMPO-ACCOUNT-UPGRADE-LIVE",
        doc: "A migration reverts with AccountHasCode only for an account with code, with AccountAlreadyConfigurable only for one with a commitment, and with InvalidConfig only for a configuration invalid for the account.",
        tip: "TIP-1113",
        since: TempoHardfork::T14,
        over: |m: &Refused| m.upgrades.iter(),
        judge: |_, upgrade| ensure!(
            !upgrade.wrongly_refused(),
            "{upgrade} reverted though the account (commitment {}, code {}) meets that check",
            upgrade.commitment,
            upgrade.code_hash
        ),
    },
];

/// Reads and checks the reverted calls a step made into the channel reserve.
pub(crate) fn check_reserve<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    let spec = reader.spec();
    if !spec.is_t15() || !reader.is_precompile(&TIP20_CHANNEL_RESERVE_ADDRESS) {
        return;
    }
    let mut refused = Refused {
        spec: Some(spec),
        ..Default::default()
    };
    read_reserve(reader, diff, scope.chain_id, &mut refused);
    if !refused.is_empty() {
        reader.run(RESERVE_CHECKS, &refused);
    }
}

/// Reads and checks the reverted calls a step made into the configurable account precompile.
pub(crate) fn check_accounts<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    let spec = reader.spec();
    if !spec.is_t14() || !reader.is_precompile(&CONFIGURABLE_ACCOUNT_ADDRESS) {
        return;
    }
    let mut refused = Refused {
        spec: Some(spec),
        ..Default::default()
    };
    read_accounts(reader, diff, &mut refused);
    if !refused.is_empty() {
        reader.run(ACCOUNT_CHECKS, &refused);
    }
}

fn reverted(outcome: &Outcome) -> Option<&Bytes> {
    match outcome {
        Outcome::Revert(data) => Some(data),
        _ => None,
    }
}

fn read_reserve<R: Reader>(reader: &mut R, diff: &Diff, chain_id: u64, refused: &mut Refused) {
    for frame in diff.calls_to(TIP20_CHANNEL_RESERVE_ADDRESS) {
        let Some(data) = reverted(&frame.outcome) else {
            continue;
        };
        let Ok(error) =
            <TIP20ChannelReserveError as alloy_sol_types::SolInterface>::abi_decode(data)
        else {
            continue;
        };
        match error {
            TIP20ChannelReserveError::SaltNotSignerCommitment(_) => {
                let Some(call) = frame.decode::<openCall>() else {
                    continue;
                };
                let signer = if call.authorizedSigner.is_zero() {
                    frame.caller
                } else {
                    call.authorizedSigner
                };
                if let Some(commitment) = unchanged_commitment(reader, signer) {
                    refused.opens.push(RefusedOpen {
                        signer,
                        salt: call.salt,
                        commitment,
                    });
                }
            }
            TIP20ChannelReserveError::SignerConfigChanged(_)
            | TIP20ChannelReserveError::RootKeyRetired(_) => {
                let Some(call) = frame.decode::<topUpCall>() else {
                    continue;
                };
                let id = call.descriptor.id(chain_id);
                let Some(state) = unchanged_state(reader, diff, id) else {
                    continue;
                };
                let signer = signer_of(&call.descriptor);
                let Some(current) = unchanged_commitment(reader, signer) else {
                    continue;
                };
                refused.top_ups.push(RefusedTopUp {
                    id,
                    signer,
                    opening: opening(&call.descriptor, state),
                    current,
                });
            }
            TIP20ChannelReserveError::InvalidSignature(_) => {
                let (method, descriptor, cumulative, signature) =
                    if let Some(call) = frame.decode::<settleCall>() {
                        (
                            "settle",
                            call.descriptor,
                            call.cumulativeAmount,
                            call.signature,
                        )
                    } else if let Some(call) = frame.decode::<closeCall>() {
                        (
                            "close",
                            call.descriptor,
                            call.cumulativeAmount,
                            call.signature,
                        )
                    } else {
                        continue;
                    };
                let id = descriptor.id(chain_id);
                let Some(state) = unchanged_state(reader, diff, id) else {
                    continue;
                };
                refused.vouchers.push(RefusedVoucher {
                    id,
                    method,
                    signer: signer_of(&descriptor),
                    opening: opening(&descriptor, state),
                    digest: voucher_digest(id, U96::from(cumulative), chain_id),
                    signature,
                });
            }
            _ => {}
        }
    }
}

fn read_accounts<R: Reader>(reader: &mut R, diff: &Diff, refused: &mut Refused) {
    for frame in diff.calls_to(CONFIGURABLE_ACCOUNT_ADDRESS) {
        let Some(data) = reverted(&frame.outcome) else {
            continue;
        };
        let Ok(error) =
            <ConfigurableAccountError as alloy_sol_types::SolInterface>::abi_decode(data)
        else {
            continue;
        };
        let account = frame.caller;
        if let Some(call) = frame.decode::<updateConfigCall>() {
            use ConfigurableAccountError as E;
            let config_error = matches!(
                error,
                E::InvalidConfig(_)
                    | E::InvalidThreshold(_)
                    | E::InvalidConfigurableAccountOwner(_)
                    | E::InvalidWeight(_)
                    | E::TooManyOwners(_)
                    | E::DuplicateOwner(_)
                    | E::InvalidOwnerOrder(_)
            );
            if !config_error {
                continue;
            }
            let Some(stored) = unchanged_commitment(reader, account) else {
                continue;
            };
            let c = &call.current;
            let current = config(c.salt, c.version, c.threshold, &c.owners);
            let next = config(
                c.salt,
                c.version.saturating_add(1),
                call.threshold,
                &call.owners,
            );
            refused.updates.push(RefusedUpdate {
                account,
                current,
                next,
                stored,
            });
        } else if let Some(call) = frame.decode::<upgradeAccountCall>() {
            use ConfigurableAccountError as E;
            let error = match error {
                E::AccountHasCode(_) => UpgradeError::AccountHasCode,
                E::AccountAlreadyConfigurable(_) => UpgradeError::AccountAlreadyConfigurable,
                E::InvalidConfig(_) => UpgradeError::InvalidConfig,
                _ => continue,
            };
            let Some(leaf) = reader.leaf(account) else {
                continue;
            };
            if leaf.before != leaf.after {
                continue;
            }
            let salt =
                keccak256([CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN, account.as_slice()].concat());
            refused.upgrades.push(RefusedUpgrade {
                account,
                error,
                commitment: leaf.before.commitment,
                code_hash: leaf.before.code_hash,
                config: config(salt, 1, call.threshold, &call.owners),
            });
        }
    }
}

/// An account's configuration commitment, `None` when the step changed it or the state lacks it.
fn unchanged_commitment<R: Reader>(reader: &mut R, account: Address) -> Option<B256> {
    let leaf = reader.leaf(account)?;
    (leaf.before.commitment == leaf.after.commitment).then_some(leaf.after.commitment)
}

/// A channel's state word, `None` when the step wrote it, it holds no channel or the state lacks
/// it.
fn unchanged_state<R: Reader>(reader: &mut R, diff: &Diff, id: B256) -> Option<State> {
    let slot = id.mapping_slot(slots::CHANNEL_STATES);
    if diff
        .word_before(TIP20_CHANNEL_RESERVE_ADDRESS, slot)
        .is_some()
    {
        return None;
    }
    let state = State(reader.sload(TIP20_CHANNEL_RESERVE_ADDRESS, slot)?);
    state.exists().then_some(state)
}

fn opening(descriptor: &ChannelDescriptor, state: State) -> B256 {
    if state.committed() {
        descriptor.salt
    } else {
        B256::ZERO
    }
}

fn signer_of(descriptor: &ChannelDescriptor) -> Address {
    if descriptor.authorizedSigner.is_zero() {
        descriptor.payer
    } else {
        descriptor.authorizedSigner
    }
}

#[cfg(test)]
mod tests {
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use invariants_core::Report;
    use tempo_contracts::precompiles::IConfigurableAccount;
    use tempo_primitives::transaction::{
        ConfigurableAccountOwner, ConfigurableAccountSignature, configurable_account_digest,
        tt_signature::PrimitiveSignature,
    };

    use super::*;

    fn broken(m: &Refused) -> Vec<String> {
        let mut report = Report::default();
        report.run(RESERVE_CHECKS, m, m.spec.as_ref());
        report.run(ACCOUNT_CHECKS, m, m.spec.as_ref());
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn t15() -> Refused {
        Refused {
            spec: Some(TempoHardfork::T15),
            ..Default::default()
        }
    }

    const SIGNER: Address = Address::repeat_byte(0x33);
    const COMMITMENT: B256 = B256::repeat_byte(0x44);

    #[test]
    fn an_open_refused_with_a_matching_or_absent_commitment_breaks() {
        for (salt, commitment, breaks) in [
            (COMMITMENT, COMMITMENT, true),
            (B256::ZERO, B256::ZERO, true),
            (B256::repeat_byte(1), B256::ZERO, true),
            (B256::repeat_byte(1), COMMITMENT, false),
        ] {
            let mut m = t15();
            m.opens.push(RefusedOpen {
                signer: SIGNER,
                salt,
                commitment,
            });
            assert_eq!(!broken(&m).is_empty(), breaks, "{salt} {commitment}");
        }
    }

    #[test]
    fn a_top_up_refused_while_the_commitment_is_unchanged_breaks() {
        for (opening, current, breaks) in [
            (COMMITMENT, COMMITMENT, true),
            (B256::ZERO, B256::ZERO, true),
            (COMMITMENT, B256::repeat_byte(1), false),
            (B256::ZERO, COMMITMENT, false),
        ] {
            let mut m = t15();
            m.top_ups.push(RefusedTopUp {
                id: B256::ZERO,
                signer: SIGNER,
                opening,
                current,
            });
            assert_eq!(
                broken(&m),
                if breaks {
                    vec!["TEMPO-CR-TOPUP-LIVE"]
                } else {
                    vec![]
                }
            );
        }
    }

    #[test]
    fn a_refused_voucher_breaks_only_when_the_table_accepts_it() {
        let owner = PrivateKeySigner::random();
        let digest = B256::repeat_byte(0x55);
        let cfg = ConfigurableAccountConfig {
            salt: B256::repeat_byte(7),
            version: 1,
            threshold: 1,
            owners: vec![ConfigurableAccountOwner {
                owner: owner.address(),
                weight: 1,
            }],
        };
        let account = Address::repeat_byte(0x99);
        let signed = |cfg: &ConfigurableAccountConfig| {
            let d = configurable_account_digest(digest, account, cfg.version);
            TempoSignature::ConfigurableAccount(
                ConfigurableAccountSignature::try_new(
                    account,
                    cfg.clone(),
                    vec![PrimitiveSignature::Secp256k1(
                        owner.sign_hash_sync(&d).unwrap(),
                    )],
                )
                .unwrap(),
            )
            .to_bytes()
        };
        let committed = cfg.commitment().unwrap();
        let voucher = |signer, opening, signature| RefusedVoucher {
            id: B256::ZERO,
            method: "settle",
            signer,
            opening,
            digest,
            signature,
        };
        let root = PrivateKeySigner::random();
        let primitive = Bytes::from(root.sign_hash_sync(&digest).unwrap().as_bytes());
        for (v, breaks) in [
            // Under the opening commitment: accepted.
            (voucher(account, committed, signed(&cfg)), true),
            // A different opening commitment: rejected.
            (voucher(account, COMMITMENT, signed(&cfg)), false),
            // The signer's own key with no opening commitment: accepted.
            (voucher(root.address(), B256::ZERO, primitive.clone()), true),
            // The signer's own key on a committed channel: rejected.
            (voucher(root.address(), committed, primitive.clone()), false),
            // Another key: rejected.
            (voucher(SIGNER, B256::ZERO, primitive), false),
        ] {
            let mut m = t15();
            m.vouchers.push(v.clone());
            assert_eq!(!broken(&m).is_empty(), breaks, "{v}");
        }
    }

    #[test]
    fn an_update_refused_from_the_stored_config_to_a_valid_one_breaks() {
        let account = Address::repeat_byte(0x99);
        let owners = |weight| {
            vec![IConfigurableAccount::ConfigurableAccountOwner {
                owner: Address::repeat_byte(0x10),
                weight,
            }]
        };
        let current = config(B256::repeat_byte(1), 1, 1, &owners(1));
        let stored = current.commitment().unwrap();
        for (next, stored, breaks) in [
            (config(current.salt, 2, 1, &owners(2)), stored, true),
            // Threshold above the reachable weight: invalid.
            (config(current.salt, 2, 3, &owners(2)), stored, false),
            // Stale current configuration.
            (config(current.salt, 2, 1, &owners(2)), COMMITMENT, false),
        ] {
            let mut m = t15();
            m.updates.push(RefusedUpdate {
                account,
                current: current.clone(),
                next,
                stored,
            });
            assert_eq!(!broken(&m).is_empty(), breaks);
        }
    }

    #[test]
    fn an_upgrade_refused_for_a_condition_that_held_breaks() {
        let account = Address::repeat_byte(0x99);
        let valid = config(
            B256::repeat_byte(1),
            1,
            1,
            &[IConfigurableAccount::ConfigurableAccountOwner {
                owner: Address::repeat_byte(0x10),
                weight: 1,
            }],
        );
        let invalid = ConfigurableAccountConfig {
            threshold: 0,
            ..valid.clone()
        };
        let code = B256::repeat_byte(0xc0);
        for (error, commitment, code_hash, cfg, breaks) in [
            (
                UpgradeError::AccountHasCode,
                B256::ZERO,
                KECCAK256_EMPTY,
                &valid,
                true,
            ),
            (
                UpgradeError::AccountHasCode,
                B256::ZERO,
                code,
                &valid,
                false,
            ),
            (
                UpgradeError::AccountAlreadyConfigurable,
                B256::ZERO,
                KECCAK256_EMPTY,
                &valid,
                true,
            ),
            (
                UpgradeError::AccountAlreadyConfigurable,
                COMMITMENT,
                KECCAK256_EMPTY,
                &valid,
                false,
            ),
            (
                UpgradeError::InvalidConfig,
                B256::ZERO,
                KECCAK256_EMPTY,
                &valid,
                true,
            ),
            (
                UpgradeError::InvalidConfig,
                B256::ZERO,
                KECCAK256_EMPTY,
                &invalid,
                false,
            ),
        ] {
            let mut m = t15();
            m.upgrades.push(RefusedUpgrade {
                account,
                error,
                commitment,
                code_hash,
                config: cfg.clone(),
            });
            assert_eq!(!broken(&m).is_empty(), breaks, "{error:?}");
        }
    }
}

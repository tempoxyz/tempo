//! Reviewed baseline and fork-specific expectations for shadow replay.
//!
//! Checks receive one difference, not a transaction, and accept it or leave it unexplained. Fork
//! rules come from one JSON file per candidate hardfork, compiled into the binary.

use super::{
    Arms, Boundary, Evidence, ObservedTx, ReplayOutcome, TxEvidence,
    analysis::{Field, FieldKind},
    fees::{PostTxFee, fee_hooks_slot_change, post_tx_fee, post_tx_fee_slot_change},
};
use crate::types::{OUTCOME_STATUS_FAILED, OUTCOME_STATUS_SUCCESS};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, IntoLogData, KECCAK256_EMPTY, Log, TxKind, U256, keccak256};
use alloy_sol_types::{SolCall as _, SolEvent as _};
use evm2::evm::AccountExtension;
use eyre::{OptionExt as _, WrapErr as _};
use serde::{
    Deserialize, Deserializer,
    de::{Error as _, value::BorrowedStrDeserializer},
};
use std::collections::{BTreeMap, HashSet};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, IAccountKeychain, INonce,
        NONCE_PRECOMPILE_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS,
    },
    zones::{
        LegacyZonePortal, T13_ZONE_PORTAL_RUNTIME, T14_ZONE_PORTAL_RUNTIME, T15_ZONE_PORTAL_RUNTIME,
    },
};
use tempo_precompiles::{
    account_keychain::{AccountKeychain, ZERO_PERIODIC_REMAINING_SENTINEL},
    configurable_account::registration_event,
    storage::{StorageAction, StorageKey},
    tip_fee_manager::amm::compute_amount_out,
    zone_factory::ZONE_PORTAL_PROXY_RUNTIME,
};
use tempo_primitives::{
    TempoTxEnvelope,
    account::{CONFIGURABLE_ACCOUNT_CODE_HASH, encode_config_commitment},
    transaction::calc_gas_balance_spending,
};

const LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS: [u8; 4] =
    LegacyZonePortal::processWithdrawalsCall::SELECTOR;

#[derive(Debug)]
pub(crate) struct Expectation {
    pub id: &'static str,
    pub check: Check,
}

impl Expectation {
    /// Whether this expectation explains the difference in `field`.
    pub(super) fn accepts(&self, ctx: &Context<'_>, field: &Field) -> Option<()> {
        let upgrades = match &self.check {
            Check::Fn(check) => return check(ctx, field),
            Check::TransactionResult(expected) => return expected.accepts(ctx, field),
            Check::SkipHeaderChecks => return None,
            Check::RuntimeUpgrade(upgrades) => upgrades,
        };
        if ctx.boundary != Boundary::PreBlock
            || field.kind != FieldKind::Code
            || field.slot.is_some()
        {
            return None;
        }
        let address = field.address?;
        let upgrade = upgrades.iter().find(|upgrade| upgrade.address == address)?;
        let Arms { real, shadow } = ctx.evidence.pre_block.as_ref()?;

        // The canonical arm may stop at an earlier runtime the shadow arm skips.
        if real
            .account(address)
            .info(|info| info.code_hash)
            .is_some_and(|(_, after)| !upgrade.from.contains(&after))
        {
            return None;
        }
        let change = shadow.account(address).0?;
        let after = change.after.as_ref()?.code_hash;

        (change
            .before
            .as_ref()
            .is_none_or(|info| info.is_empty_code_hash() || upgrade.from.contains(&info.code_hash))
            && after == upgrade.to)
            .then_some(())
    }
}

#[derive(Debug)]
pub(crate) enum Check {
    /// A check written in Rust. `None` leaves the difference unexplained.
    Fn(fn(&Context<'_>, &Field) -> Option<()>),
    /// Pre-block code changes the candidate makes to these accounts.
    RuntimeUpgrade(Vec<RuntimeUpgrade>),
    /// A configured difference in a transaction's target, selector, status, and output.
    TransactionResult(TransactionResultExpectation),
    /// The candidate skips the header checks the rule's fork introduces, which read state blocks
    /// of earlier forks never read. Explains no field difference.
    SkipHeaderChecks,
}

/// A code change the candidate's pre-block setup makes to `address`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeUpgrade {
    /// The account whose code changes.
    #[serde(deserialize_with = "address")]
    address: Address,
    /// Code hashes the account may have before the change, besides empty code.
    #[serde(deserialize_with = "runtimes")]
    from: Vec<B256>,
    /// The code hash after the change.
    #[serde(deserialize_with = "runtime")]
    to: B256,
}

#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub boundary: Boundary,
    pub evidence: &'a Evidence,
    pub watched: &'a BTreeMap<Address, ReplayOutcome>,
    pub base_fee: Option<u64>,
    pub tx: Option<&'a TempoTxEnvelope>,
    pub sender: Option<Address>,
}

impl Context<'_> {
    /// Returns the observed transaction pair as `(real, shadow)` at this boundary.
    fn observed_txs(&self) -> Option<(&ObservedTx, &ObservedTx)> {
        let Boundary::Transaction(index) = self.boundary else {
            return None;
        };
        let TxEvidence::Differs(arms) = self.evidence.txs.get(index)? else {
            return None;
        };
        Some((&arms.real, &arms.shadow))
    }

    /// Returns both fee transfers when their parameters match and each hook charge matches gas.
    fn verified_fee_transfers<'a>(
        &self,
        real: &'a ObservedTx,
        shadow: &'a ObservedTx,
    ) -> Option<(PostTxFee<'a>, PostTxFee<'a>)> {
        let (real_fee, shadow_fee) = (post_tx_fee(&real.actions)?, post_tx_fee(&shadow.actions)?);
        let price = self.tx?.effective_gas_price(self.base_fee);
        ((real_fee.token, real_fee.payer, real_fee.max)
            == (shadow_fee.token, shadow_fee.payer, shadow_fee.max)
            && real.fee_normalized.is_some()
            && real_fee.charged == calc_gas_balance_spending(real.charged_gas, price)
            && shadow.fee_normalized.is_some()
            && shadow_fee.charged == calc_gas_balance_spending(shadow.charged_gas, price))
        .then_some((real_fee, shadow_fee))
    }

    /// Returns normalized log hashes only when both fee transfers match gas and share an index.
    pub(super) fn verified_fee_log_hashes(&self) -> Option<(B256, B256)> {
        let (real, shadow) = self.observed_txs()?;
        let (real_fee, shadow_fee) = self.verified_fee_transfers(real, shadow)?;
        (real_fee.log == shadow_fee.log).then_some((real.fee_normalized?, shadow.fee_normalized?))
    }
}

/// A configured candidate outcome on a single call with empty outputs.
#[derive(Debug)]
pub(crate) struct TransactionResultExpectation {
    target: TransactionTarget,
    selector: Option<[u8; 4]>,
    expected: ExpectedOutcome,
}

impl TransactionResultExpectation {
    fn accepts(&self, ctx: &Context<'_>, field: &Field) -> Option<()> {
        if !matches!(ctx.boundary, Boundary::Transaction(_))
            || (field.fee_associated && field.kind != FieldKind::Storage)
        {
            return None;
        }
        let tx = ctx.tx?;
        let mut calls = tx.calls();
        let (TxKind::Call(target), input) = calls.next()? else {
            return None;
        };
        // Reject multi-call batches, expiring nonces, and pre-call authorizations that survive revert.
        if calls.next().is_some()
            || tx.is_expiring_nonce()
            || tx.authorization_list().is_some_and(|list| !list.is_empty())
            || tx
                .tempo_authorization_list()
                .is_some_and(|list| !list.is_empty())
            || tx
                .as_aa()
                .is_some_and(|aa| aa.tx().key_authorization.is_some())
            || self.selector.is_some_and(|s| !input.starts_with(&s))
        {
            return None;
        }
        let (real, shadow) = ctx.observed_txs()?;
        let (succeeded, failed) = self.expected.arms(real, shadow);
        if !self.target.matches(target, real, shadow)
            || succeeded.outcome.0 != OUTCOME_STATUS_SUCCESS
            || failed.outcome.0 != OUTCOME_STATUS_FAILED
            || failed.outcome.1 != "Revert"
            || real.output_hash != KECCAK256_EMPTY
            || shadow.output_hash != KECCAK256_EMPTY
        {
            return None;
        }
        let sender = ctx.sender?;
        let next_nonce = tx.nonce().checked_add(1)?;
        let nonce_key = tx.nonce_key().filter(|key| !key.is_zero());
        let nonce_slot = nonce_key.map(|key| key.mapping_slot(sender.mapping_slot(U256::ZERO)));
        let expected_sender_nonce = nonce_key.is_none().then_some((tx.nonce(), next_nonce));
        let ca = tx.as_aa().and_then(|aa| {
            let sig = aa.signature();
            sig.as_configurable_account()
                .or_else(|| sig.as_keychain()?.signature.as_configurable_account())
        });
        let ca_reg = ca.filter(|sig| {
            let action =
                StorageAction::ConfigCommitment(sig.account(), B256::ZERO, sig.config_commitment());
            failed.actions.contains(&action) && succeeded.actions.contains(&action)
        });
        // Always check reverted-arm logs and state so leaked effects matching the succeeded arm
        // are never hidden.
        let mut pre = Vec::with_capacity(3);
        if let Some(nonce_key) = nonce_key {
            pre.push(Log {
                address: NONCE_PRECOMPILE_ADDRESS,
                data: INonce::NonceIncremented {
                    account: sender,
                    nonceKey: nonce_key,
                    newNonce: next_nonce,
                }
                .encode_log_data(),
            });
        }
        if let Some(sig) = ca_reg {
            pre.push(Log {
                address: CONFIGURABLE_ACCOUNT_ADDRESS,
                data: registration_event(sig.account(), sig.config()).into_log_data(),
            });
        }
        let price = tx.effective_gas_price(ctx.base_fee);
        let fees = if calc_gas_balance_spending(tx.gas_limit(), price).is_zero() {
            if post_tx_fee(&real.actions).is_some()
                || post_tx_fee(&shadow.actions).is_some()
                || failed.receipt_logs != pre
            {
                return None;
            }
            None
        } else {
            let (real_fee, shadow_fee) = ctx.verified_fee_transfers(real, shadow)?;
            let (_, failed_fee) = self.expected.arms(&real_fee, &shadow_fee);
            let spends_limit = |fee: &PostTxFee<'_>| {
                fee.pre_actions.iter().any(|action| {
                    action.address() == ACCOUNT_KEYCHAIN_ADDRESS
                        && matches!(
                            action,
                            StorageAction::Sstore(..)
                                | StorageAction::Sinc(..)
                                | StorageAction::Sdec(..)
                        )
                })
            };
            let (real_spends_limit, failed_spends_limit) =
                (spends_limit(&real_fee), spends_limit(&failed_fee));
            if real_spends_limit != failed_spends_limit {
                return None;
            }
            if failed_spends_limit {
                let aa = tx.as_aa()?;
                let keychain = aa.signature().as_keychain()?;
                let key_id = keychain.key_id(&aa.signature_hash()).ok()?;
                let log = failed.receipt_logs.get(pre.len())?;
                if log.address != ACCOUNT_KEYCHAIN_ADDRESS {
                    return None;
                }
                let spend = IAccountKeychain::AccessKeySpend::decode_log(log).ok()?;
                let remaining_slot = AccountKeychain::spending_limit_remaining_slot(
                    sender,
                    key_id,
                    failed_fee.token,
                );
                let limit_change = |fee: &PostTxFee<'_>| {
                    fee.pre_actions.iter().find_map(|action| match *action {
                        StorageAction::Sstore(address, slot, before, after)
                            if address == ACCOUNT_KEYCHAIN_ADDRESS && slot == remaining_slot =>
                        {
                            Some((before, after))
                        }
                        StorageAction::Sinc(address, slot, before, delta)
                            if address == ACCOUNT_KEYCHAIN_ADDRESS && slot == remaining_slot =>
                        {
                            Some((before, before.checked_add(delta)?))
                        }
                        StorageAction::Sdec(address, slot, before, delta)
                            if address == ACCOUNT_KEYCHAIN_ADDRESS && slot == remaining_slot =>
                        {
                            Some((before, before.checked_sub(delta)?))
                        }
                        _ => None,
                    })
                };
                let (real_before, real_after) = limit_change(&real_fee)?;
                let (failed_before, failed_after) = limit_change(&failed_fee)?;
                if failed_fee.payer != sender
                    || spend.data.account != sender
                    || spend.data.publicKey != key_id
                    || spend.data.token != failed_fee.token
                    || spend.data.amount != failed_fee.max
                    || real_before != failed_before
                    || real_after != failed_after
                    || (failed_after != spend.data.remainingLimit
                        && !(spend.data.remainingLimit.is_zero()
                            && failed_after == ZERO_PERIODIC_REMAINING_SENTINEL))
                {
                    return None;
                }
                pre.push(log.clone());
            }
            if failed_fee.log != pre.len()
                || failed.receipt_logs.len() != pre.len() + 1
                || failed.receipt_logs.get(..pre.len()) != Some(pre.as_slice())
            {
                return None;
            }
            Some((real_fee, shadow_fee))
        };
        if succeeded.receipt_logs.get(..pre.len()) != Some(pre.as_slice())
            || failed.changes.account(sender).info(|info| info.nonce) != expected_sender_nonce
        {
            return None;
        }
        let ca_ext = ca_reg.map(|sig| {
            (
                sig.account(),
                AccountExtension::from(encode_config_commitment(sig.config_commitment())),
            )
        });
        if let Some((ca_addr, ref ext)) = ca_ext {
            let acc = failed.changes.account(ca_addr);
            if acc.info(|i| i.code_hash) != Some((KECCAK256_EMPTY, CONFIGURABLE_ACCOUNT_CODE_HASH))
                || acc.info(|i| i.extension.clone())
                    != Some((AccountExtension::default(), ext.clone()))
            {
                return None;
            }
        }
        let nonce_delta = (U256::from(tx.nonce()), U256::from(next_nonce));
        let has_2d_nonce = nonce_slot.is_none_or(|slot| {
            failed.changes.0.contains_key(&NONCE_PRECOMPILE_ADDRESS)
                && failed.actions.contains(&StorageAction::Sstore(
                    NONCE_PRECOMPILE_ADDRESS,
                    slot,
                    nonce_delta.0,
                    nonce_delta.1,
                ))
        });
        if !has_2d_nonce
            || !failed.changes.0.iter().all(|(&addr, change)| {
                let acc = failed.changes.account(addr);
                let is_ca_reg = ca_ext.as_ref().is_some_and(|(a, _)| *a == addr);
                let created = ((addr == sender && expected_sender_nonce.is_some()) || is_ca_reg)
                    && change.before.is_none()
                    && change.after.is_some()
                    && change.storage.is_empty();
                let storage_ok = if addr == NONCE_PRECOMPILE_ADDRESS {
                    nonce_slot.is_some_and(|slot| {
                        change.storage.len() == 1 && change.storage.get(&slot) == Some(&nonce_delta)
                    })
                } else {
                    change.storage.keys().all(|&slot| {
                        acc.storage(slot).is_none_or(|net| {
                            fee_hooks_slot_change(&failed.actions, addr, slot) == Some(net)
                        })
                    })
                };
                (!change.storage_reset || created)
                    && acc.info(|i| i.balance).is_none()
                    && (addr == sender || acc.info(|i| i.nonce).is_none())
                    && (created || acc.existence().is_none())
                    && (is_ca_reg
                        || (acc.info(|i| i.code_hash).is_none()
                            && acc.info(|i| i.extension.clone()).is_none()))
                    && storage_ok
            })
        {
            return None;
        }
        if matches!(
            field.kind,
            FieldKind::Outcome | FieldKind::Output | FieldKind::ReceiptLogs
        ) {
            return Some(());
        }
        let address = field.address?;
        let ca_addr = ca.map(|sig| sig.account());
        match field.kind {
            FieldKind::Nonce => {
                address != sender
                    || succeeded
                        .changes
                        .account(sender)
                        .info(|i| i.nonce)
                        .is_some_and(|(before, after)| match expected_sender_nonce {
                            Some((n, next)) => before == n && after > next,
                            None => after > before,
                        })
            }
            FieldKind::Existence => address != sender && ca_addr != Some(address),
            FieldKind::Code | FieldKind::Extension => ca_addr != Some(address),
            FieldKind::Storage if field.fee_associated => {
                if matches!(
                    address,
                    NONCE_PRECOMPILE_ADDRESS | CONFIGURABLE_ACCOUNT_ADDRESS
                ) {
                    return None;
                }
                let ((real_fee, shadow_fee), slot) = (fees?, field.slot?);
                if fee_route(&real_fee)? != fee_route(&shadow_fee)? {
                    return None;
                }
                let (succeeded_fee, _) = self.expected.arms(real_fee, shadow_fee);
                let (s_before, s_after) = *succeeded.changes.0.get(&address)?.storage.get(&slot)?;
                let (f_before, _) = *failed.changes.0.get(&address)?.storage.get(&slot)?;
                s_before == f_before
                    && post_tx_fee_slot_change(&succeeded_fee, address, slot, s_after)
                        .is_some_and(|(_, after)| after == s_after)
            }
            FieldKind::Storage => !matches!(
                address,
                NONCE_PRECOMPILE_ADDRESS | CONFIGURABLE_ACCOUNT_ADDRESS
            ),
            FieldKind::Balance | FieldKind::StorageReset => true,
            _ => false,
        }
        .then_some(())
    }
}

#[derive(Clone, Copy, Debug)]
enum TransactionTarget {
    /// A single known contract or precompile address.
    Address(Address),
    /// Any deployed contract with the given runtime code hash on both arms.
    Contract(B256),
}

impl TransactionTarget {
    fn matches(self, target: Address, real: &ObservedTx, shadow: &ObservedTx) -> bool {
        match self {
            Self::Address(expected) => target == expected,
            Self::Contract(code_hash) => {
                real.target_code_hash == Some(code_hash)
                    && shadow.target_code_hash == Some(code_hash)
            }
        }
    }
}

impl<'de> Deserialize<'de> for TransactionTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let d = BorrowedStrDeserializer::<D::Error>::new(<&str>::deserialize(deserializer)?);
        address(d)
            .map(Self::Address)
            .or_else(|_| runtime(d).map(Self::Contract))
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ExpectedOutcome {
    /// Candidate reverts where canonical succeeded.
    Revert,
    /// Candidate succeeds where canonical reverted.
    Success,
}

impl ExpectedOutcome {
    fn arms<T>(self, real: T, shadow: T) -> (T, T) {
        match self {
            Self::Revert => (real, shadow),
            Self::Success => (shadow, real),
        }
    }
}

/// Extracts the verified FeeAMM swap route for a post-transaction fee hook.
fn fee_route(fee: &PostTxFee<'_>) -> Option<Vec<U256>> {
    let mut amount = fee.charged;
    let mut keys = Vec::new();
    for action in fee.actions {
        if let StorageAction::FeeAmmSwap(key, _, amount_in) = action {
            if *amount_in != amount || keys.len() == 2 {
                return None;
            }
            keys.push(*key);
            amount = compute_amount_out(amount).ok()?;
        }
    }
    Some(keys)
}

/// Accepts storage effects matching verified fee hooks and gas-derived charges.
static FEE_STATE: Expectation = Expectation {
    id: "fee.post-tx-state",
    check: Check::Fn(|ctx, field| {
        if field.kind != FieldKind::Storage || !field.fee_associated {
            return None;
        }
        let (address, slot) = (field.address?, field.slot?);
        let (real, shadow) = ctx.observed_txs()?;
        let (real_fee, shadow_fee) = ctx.verified_fee_transfers(real, shadow)?;
        // A different fee route cannot be inferred from a changed fee amount alone.
        if fee_route(&real_fee)? != fee_route(&shadow_fee)? {
            return None;
        }
        let real_net = real.changes.account(address).storage(slot)?;
        let shadow_net = shadow.changes.account(address).storage(slot)?;
        let (real_before, real_after) =
            post_tx_fee_slot_change(&real_fee, address, slot, real_net.1)?;
        let (shadow_before, shadow_after) =
            post_tx_fee_slot_change(&shadow_fee, address, slot, shadow_net.1)?;
        // Compare post-hook entry values so call effects are not attributed to fee differences.
        if real_before != shadow_before {
            return None;
        }
        (real_net.0 == shadow_net.0 && real_net.1 == real_after && shadow_net.1 == shadow_after)
            .then_some(())
    }),
};

/// The rules of one candidate hardfork's rule file, each with the fork that introduces it, in fork
/// order.
#[derive(Debug)]
pub(crate) struct Rules(Vec<(TempoHardfork, Expectation)>);

impl Rules {
    /// The baseline check, then the rules of forks `canonical` does not have, in order.
    pub(crate) fn between(&self, canonical: TempoHardfork) -> Vec<&Expectation> {
        // Gas-derived fee differences can occur for any fork pair.
        std::iter::once(&FEE_STATE)
            .chain(
                self.0
                    .iter()
                    .filter(|(fork, _)| *fork > canonical)
                    .map(|(_, rule)| rule),
            )
            .collect()
    }
}

/// The rules for replay under `candidate`. Errors if `candidate` has no rule file or its file is
/// invalid.
pub(crate) fn load(candidate: TempoHardfork) -> eyre::Result<Rules> {
    let json =
        rule_file(candidate).ok_or_eyre(format!("no shadow expectations for {candidate}"))?;
    parse(candidate, json).wrap_err_with(|| format!("invalid shadow expectations for {candidate}"))
}

fn rule_file(candidate: TempoHardfork) -> Option<&'static str> {
    match candidate {
        TempoHardfork::T14 => Some(include_str!("t14.json")),
        TempoHardfork::T15 => Some(include_str!("t15.json")),
        _ => None,
    }
}

fn parse(candidate: TempoHardfork, json: &'static str) -> eyre::Result<Rules> {
    let mut ids = HashSet::from([FEE_STATE.id]);
    let mut previous = TempoHardfork::Genesis;
    let mut rules = Vec::new();
    for rule in serde_json::from_str::<Vec<Rule<'static>>>(json)? {
        let (id, fork, check) = match rule {
            Rule::RuntimeUpgrade { id, fork, accounts } => {
                let mut addresses = HashSet::new();
                if let Some(upgrade) = accounts
                    .iter()
                    .find(|upgrade| !addresses.insert(upgrade.address))
                {
                    eyre::bail!("expectation {id} lists account {} twice", upgrade.address);
                }
                (id, fork, Check::RuntimeUpgrade(accounts))
            }
            Rule::TransactionResult {
                id,
                fork,
                target,
                selector,
                expected,
            } => (
                id,
                fork,
                Check::TransactionResult(TransactionResultExpectation {
                    target,
                    selector,
                    expected,
                }),
            ),
            Rule::SkipHeaderChecks { id, fork } => (id, fork, Check::SkipHeaderChecks),
        };
        eyre::ensure!(ids.insert(id), "duplicate expectation {id}");
        eyre::ensure!(
            previous <= fork && fork <= candidate,
            "expectation {id} for {fork} is out of fork order or after {candidate}"
        );
        previous = fork;
        rules.push((fork, Expectation { id, check }));
    }
    Ok(Rules(rules))
}

/// A fork rule as a rule file lists it, naming `tempo-contracts` constants.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Rule<'a> {
    RuntimeUpgrade {
        id: &'a str,
        fork: TempoHardfork,
        accounts: Vec<RuntimeUpgrade>,
    },
    TransactionResult {
        id: &'a str,
        fork: TempoHardfork,
        target: TransactionTarget,
        #[serde(default, deserialize_with = "opt_selector")]
        selector: Option<[u8; 4]>,
        expected: ExpectedOutcome,
    },
    SkipHeaderChecks {
        id: &'a str,
        fork: TempoHardfork,
    },
}

/// Defines `$name`, deserializing `$map` of a constant a rule file names.
macro_rules! named_constants {
    ($name:ident -> $ty:ty = $map:path { $($constant:ident),* $(,)? }) => {
        fn $name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<$ty, D::Error> {
            match <&str>::deserialize(deserializer)? {
                $(stringify!($constant) => Ok($map($constant)),)*
                name => Err(D::Error::custom(format!("unknown constant {name}"))),
            }
        }
    };
}

fn runtimes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<B256>, D::Error> {
    #[derive(Deserialize)]
    struct Runtime(#[serde(deserialize_with = "runtime")] B256);
    Ok(Vec::<Runtime>::deserialize(deserializer)?
        .into_iter()
        .map(|runtime| runtime.0)
        .collect())
}

fn opt_selector<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<[u8; 4]>, D::Error> {
    Option::<&str>::deserialize(deserializer)?
        .map(|name| selector(BorrowedStrDeserializer::<D::Error>::new(name)))
        .transpose()
}

named_constants!(selector -> [u8; 4] = std::convert::identity {
    LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS,
});

named_constants!(address -> Address = Address::from { ZONE_PORTAL_IMPL_ADDRESS });

named_constants!(runtime -> B256 = keccak256 {
    T13_ZONE_PORTAL_RUNTIME,
    T14_ZONE_PORTAL_RUNTIME,
    T15_ZONE_PORTAL_RUNTIME,
    ZONE_PORTAL_PROXY_RUNTIME,
});

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Block, Failure, RecoveredBlock,
            analysis::{AccountChange, MAX_SAMPLES, Report, StepChanges},
            tests::missing_account,
        },
        *,
    };
    use crate::{
        exec::db::Keys,
        types::{Change, Delta},
    };
    use alloy_consensus::transaction::SignerRecoverable as _;
    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{Bytes, Signature};
    use alloy_signer::SignerSync as _;
    use evm2::evm::AccountInfo;
    use tempo_contracts::{
        precompiles::{
            ACCOUNT_KEYCHAIN_ADDRESS, IAccountKeychain, ITIP20, TIP_FEE_MANAGER_ADDRESS,
            ZONE_VERIFIER_ADDRESS,
        },
        zones::{T13_ZONE_VERIFIER_RUNTIME, ZONE_PORTAL_RUNTIME},
    };
    use tempo_precompiles::{storage::FeeHook, tip20::tip20_slots, zone_factory::portal_address};
    use tempo_primitives::{
        TempoTransaction,
        transaction::{
            Call, ConfigurableAccountConfig, ConfigurableAccountOwner,
            ConfigurableAccountSignature, KeyAuthorization, KeychainSignature, KeychainVersion,
            PrimitiveSignature, SignatureType, TempoSignature, TempoSignedAuthorization,
        },
    };
    use test_case::test_case;

    fn changes(address: Address, change: AccountChange) -> StepChanges {
        StepChanges([(address, change)].into())
    }

    fn nonce_change(before: u64, after: u64) -> AccountChange {
        AccountChange {
            before: Some(AccountInfo {
                nonce: before,
                ..Default::default()
            }),
            after: Some(AccountInfo {
                nonce: after,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn code_change(before: Option<AccountInfo>, code_hash: B256) -> AccountChange {
        AccountChange {
            before,
            after: Some(AccountInfo {
                code_hash,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn accepts_pre_block(
        rule: &Expectation,
        field: &Field,
        real: StepChanges,
        shadow: StepChanges,
    ) -> bool {
        let evidence = Evidence {
            pre_block: Some(Arms { real, shadow }),
            ..Default::default()
        };
        let ctx = Context {
            boundary: Boundary::PreBlock,
            evidence: &evidence,
            watched: &BTreeMap::new(),
            base_fee: None,
            tx: None,
            sender: None,
        };
        rule.accepts(&ctx, field).is_some()
    }

    /// The rule `id` from the T15 rule file, which lists every fork rule.
    fn rule(id: &str) -> Expectation {
        load(TempoHardfork::T15)
            .unwrap()
            .0
            .into_iter()
            .find_map(|(_, rule)| (rule.id == id).then_some(rule))
            .unwrap()
    }

    #[test]
    fn accepts_exact_bytecode_upgrades() {
        let address = ZONE_PORTAL_IMPL_ADDRESS;
        let step = |before, code_hash| changes(address, code_change(before, code_hash));
        let unchanged = || step(Some(AccountInfo::default()), KECCAK256_EMPTY);
        let upgraded = |runtime: &Bytes| step(None, keccak256(runtime));
        let code = Field {
            kind: FieldKind::Code,
            address: Some(address),
            slot: None,
            fee_associated: false,
        };
        let t14 = &rule("t14.zone-portal-upgrade");
        assert!(accepts_pre_block(
            t14,
            &code,
            unchanged(),
            upgraded(&T14_ZONE_PORTAL_RUNTIME)
        ));
        assert!(accepts_pre_block(
            t14,
            &code,
            upgraded(&T13_ZONE_PORTAL_RUNTIME),
            upgraded(&T14_ZONE_PORTAL_RUNTIME)
        ));
        assert!(!accepts_pre_block(
            t14,
            &code,
            step(None, keccak256("unexpected")),
            upgraded(&T14_ZONE_PORTAL_RUNTIME)
        ));
        assert!(!accepts_pre_block(
            t14,
            &code,
            unchanged(),
            upgraded(&T13_ZONE_PORTAL_RUNTIME)
        ));

        let verifier = Field {
            address: Some(ZONE_VERIFIER_ADDRESS),
            ..code
        };
        let upgraded = || {
            changes(
                ZONE_VERIFIER_ADDRESS,
                code_change(None, keccak256(&T13_ZONE_VERIFIER_RUNTIME)),
            )
        };
        let real = StepChanges::default;
        let t15 = &rule("t15.zone-runtime-upgrade");
        // T14 and T15 leave the verifier on its T13 runtime.
        assert!(!accepts_pre_block(t14, &verifier, real(), upgraded()));
        assert!(!accepts_pre_block(t15, &verifier, real(), upgraded()));

        let upgrades = |before: &Bytes, after: &Bytes| {
            let before = AccountInfo {
                code_hash: keccak256(before),
                ..Default::default()
            };
            accepts_pre_block(t15, &code, real(), step(Some(before), keccak256(after)))
        };
        for before in [T13_ZONE_PORTAL_RUNTIME, T14_ZONE_PORTAL_RUNTIME] {
            assert!(upgrades(&before, &T15_ZONE_PORTAL_RUNTIME));
        }
        assert!(!upgrades(&ZONE_PORTAL_RUNTIME, &T15_ZONE_PORTAL_RUNTIME));
        assert!(!upgrades(
            &T13_ZONE_PORTAL_RUNTIME,
            &T14_ZONE_PORTAL_RUNTIME
        ));
    }

    #[test]
    fn selects_only_newly_active_forks() {
        use TempoHardfork::*;
        let ids = |canonical, candidate| {
            load(candidate)
                .unwrap()
                .between(canonical)
                .into_iter()
                .map(|rule| rule.id)
                .collect::<Vec<_>>()
        };
        let [
            fee,
            t14,
            fee_recipient,
            t15,
            transaction_result,
            dkg_outcome,
        ] = [
            FEE_STATE.id,
            "t14.zone-portal-upgrade",
            "t14.proposer-fee-recipient-check",
            "t15.zone-runtime-upgrade",
            "t15.legacy-withdrawal-selector-revert",
            "t15.boundary-dkg-outcome-check",
        ];
        assert_eq!(ids(T13, T14), [fee, t14, fee_recipient]);
        assert_eq!(ids(T14, T14), [fee]);
        assert_eq!(ids(T14, T15), [fee, t15, transaction_result, dkg_outcome]);
        assert_eq!(
            ids(T13, T15),
            [
                fee,
                t14,
                fee_recipient,
                t15,
                transaction_result,
                dkg_outcome
            ]
        );
        assert_eq!(
            load(T13).unwrap_err().to_string(),
            "no shadow expectations for T13"
        );
    }

    #[test]
    fn rule_files_load_and_agree_on_shared_rules() {
        let mut rules = std::collections::HashMap::new();
        for &fork in TempoHardfork::VARIANTS {
            let Some(json) = rule_file(fork) else {
                continue;
            };
            load(fork).unwrap();
            for rule in serde_json::from_str::<Vec<serde_json::Value>>(json).unwrap() {
                let id = rule["id"].as_str().unwrap().to_owned();
                let first = rules.entry(id.clone()).or_insert_with(|| rule.clone());
                assert_eq!(*first, rule, "{id} differs in the {fork} rule file");
            }
        }
    }

    const PORTAL: &str = "ZONE_PORTAL_IMPL_ADDRESS";

    #[test_case(&[("a", "T14", &[PORTAL]), ("a", "T14", &[PORTAL])], None => "duplicate expectation a")]
    #[test_case(&[("fee.post-tx-state", "T14", &[PORTAL])], None => "duplicate expectation fee.post-tx-state")]
    #[test_case(&[("a", "T14", &[PORTAL]), ("b", "T13", &[PORTAL])], None => "expectation b for T13 is out of fork order or after T14")]
    #[test_case(&[("a", "T15", &[PORTAL])], None => "expectation a for T15 is out of fork order or after T14")]
    #[test_case(&[("a", "T14", &["ZONE_PORTAL"])], None => "unknown constant ZONE_PORTAL at line 1 column 142")]
    #[test_case(&[("a", "T14", &[PORTAL, PORTAL])], None => "expectation a lists account 0x5AD1000000000000000000000000000000000000 twice")]
    #[test_case(&[("a", "T14", &[PORTAL])], Some((r#""to""#, r#""extra": 1, "to""#)) => "unknown field `extra`, expected one of `address`, `from`, `to` at line 1 column 167")]
    #[test_case(&[("a", "T14", &[PORTAL])], Some((r#""kind""#, r#""extra": 1, "kind""#)) => "unknown field `extra`, expected one of `id`, `fork`, `accounts` at line 1 column 167")]
    #[test_case(&[("a", "T14", &[PORTAL])], Some(("runtime-upgrade", "skip-header-checks")) => "unknown field `accounts`, expected `id` or `fork` at line 1 column 158")]
    #[test_case(&[("a", "T14", &[PORTAL])], Some(("runtime-upgrade", "storage")) => "unknown variant `storage`, expected one of `runtime-upgrade`, `transaction-result`, `skip-header-checks` at line 1 column 45")]
    fn invalid_rule_file(rules: &[(&str, &str, &[&str])], edit: Option<(&str, &str)>) -> String {
        let rules = rules.iter().map(|(id, fork, addresses)| {
            let accounts = addresses.iter().map(|address| {
                format!(r#"{{"address": "{address}", "from": [], "to": "T14_ZONE_PORTAL_RUNTIME"}}"#)
            });
            let accounts = accounts.collect::<Vec<_>>().join(", ");
            format!(r#"{{"id": "{id}", "fork": "{fork}", "kind": "runtime-upgrade", "accounts": [{accounts}]}}"#)
        });
        let mut json = format!("[{}]", rules.collect::<Vec<_>>().join(", "));
        if let Some((from, to)) = edit {
            json = json.replace(from, to);
        }
        format!("{:#}", parse(TempoHardfork::T14, json.leak()).unwrap_err())
    }

    /// A block of `txs` empty transactions at a zero base fee.
    fn block(txs: usize) -> RecoveredBlock<Block> {
        let mut block = Block::default();
        block.header.inner.base_fee_per_gas = Some(0);
        block.body.transactions = vec![sign(base_tx(vec![])); txs];
        let senders = vec![Address::ZERO; txs];
        RecoveredBlock::new_unhashed(block, senders)
    }

    /// Complete evidence of `txs` transactions the candidate reproduced exactly.
    fn evidence(txs: usize) -> Evidence {
        Evidence {
            pre_block: Some(Arms::default()),
            txs: (0..txs).map(|_| TxEvidence::Same).collect(),
            post_block: Some(Arms::default()),
            ..Default::default()
        }
    }

    /// Marks transaction `index` as differing, charged `gas` in each arm, and returns both arms.
    fn differs(evidence: &mut Evidence, index: usize, gas: [u64; 2]) -> &mut Arms<ObservedTx> {
        let observed = |charged_gas| ObservedTx {
            charged_gas,
            ..Default::default()
        };
        evidence.txs[index] = TxEvidence::Differs(Box::new(Arms {
            real: observed(gas[0]),
            shadow: observed(gas[1]),
        }));
        let TxEvidence::Differs(arms) = &mut evidence.txs[index] else {
            unreachable!("set above");
        };
        arms
    }

    fn arms(evidence: &mut Evidence) -> &mut Arms<ObservedTx> {
        match &mut evidence.txs[0] {
            TxEvidence::Differs(arms) => arms,
            _ => unreachable!("set above"),
        }
    }

    fn shadow(evidence: &mut Evidence) -> &mut ObservedTx {
        &mut arms(evidence).shadow
    }

    fn storage_change(slot: U256, before: U256, after: U256) -> AccountChange {
        AccountChange {
            storage: [(slot, (before, after))].into(),
            ..Default::default()
        }
    }

    fn write_slot(tx: &mut ObservedTx, value: u64) {
        let address = Address::ZERO;
        let slot = U256::ZERO;
        tx.changes = changes(
            address,
            AccountChange {
                before: Some(AccountInfo::default()),
                after: Some(AccountInfo::default()),
                storage: [(slot, (U256::from(1_000), U256::from(value)))].into(),
                ..Default::default()
            },
        );
        tx.actions = post_fee(U256::ZERO, 0);
        tx.actions.insert(
            3,
            StorageAction::Sstore(address, slot, U256::from(1_000), U256::from(value)),
        );
    }

    /// Analyzes `evidence`, returning the block verdict and each address's own.
    fn watch<const N: usize>(
        evidence: &Evidence,
        rules: &[&Expectation],
        block: &RecoveredBlock<Block>,
        addresses: [Address; N],
    ) -> (Report, ReplayOutcome, [ReplayOutcome; N]) {
        let mut watched = addresses
            .map(|address| (address, ReplayOutcome::Match))
            .into();
        let report = Report::analyze(evidence, rules, block, &watched);
        let outcome = report.watched_outcome(evidence, &mut watched);
        (report, outcome, addresses.map(|address| watched[&address]))
    }

    #[test]
    fn equal_boundaries_do_not_invoke_rules() {
        let rule = Expectation {
            id: "must-not-run",
            check: Check::Fn(|_, _| panic!("equal values")),
        };
        let mut evidence = evidence(2);
        differs(&mut evidence, 1, [21_000, 21_000]);
        let report = Report::analyze(&evidence, &[&rule], &block(2), &BTreeMap::new());
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Match);
        assert_eq!(report.boundaries_evaluated, 4);
        assert_eq!(report.boundaries_not_evaluated, 0);
    }

    #[test]
    fn skipped_header_checks_are_expected() {
        let evidence = evidence(1);
        let rule = Expectation {
            id: "t14.proposer-fee-recipient-check",
            check: Check::SkipHeaderChecks,
        };
        let (report, outcome, verdicts) = watch(&evidence, &[&rule], &block(1), [Address::ZERO]);
        assert_eq!(
            report.expected,
            [("t14.proposer-fee-recipient-check", 1)].into()
        );
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Expected);
        assert_eq!(outcome, ReplayOutcome::Expected);
        assert_eq!(verdicts, [ReplayOutcome::Expected]);
    }

    #[test]
    fn block_changes_only_affect_the_changed_address() {
        let mut evidence = evidence(1);
        let upgrade = rule("t14.zone-portal-upgrade");
        let address = ZONE_PORTAL_IMPL_ADDRESS;
        evidence.pre_block = Some(Arms {
            real: changes(
                address,
                code_change(None, keccak256(&T13_ZONE_PORTAL_RUNTIME)),
            ),
            shadow: changes(
                address,
                code_change(None, keccak256(&T14_ZONE_PORTAL_RUNTIME)),
            ),
        });
        let changed = Address::repeat_byte(1);
        evidence.post_block.as_mut().unwrap().shadow =
            changes(changed, code_change(None, B256::repeat_byte(1)));
        let addresses = [address, changed, Address::ZERO];
        let (_, outcome, verdicts) = watch(&evidence, &[&upgrade], &block(1), addresses);
        assert_eq!(outcome, ReplayOutcome::Findings);
        assert_eq!(
            verdicts,
            [
                ReplayOutcome::Expected,
                ReplayOutcome::Findings,
                ReplayOutcome::Match
            ]
        );
    }

    #[test]
    fn gas_only_difference_does_not_hide_unverified_fee_state() {
        let mut evidence = evidence(2);
        differs(&mut evidence, 0, [21_000, 21_200]);
        let report = Report::analyze(&evidence, &[], &block(2), &BTreeMap::new());
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Match);

        write_slot(&mut differs(&mut evidence, 0, [21_000, 21_200]).shadow, 800);
        let report = Report::analyze(&evidence, &[&FEE_STATE], &block(2), &BTreeMap::new());
        assert_eq!(report.unexplained, 1);
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Findings);
        let field = report.samples[0].1.field;
        assert_eq!(field.kind, FieldKind::Storage);
        assert_eq!(field.address, Some(Address::ZERO));
        assert_eq!(field.slot, Some(U256::ZERO));
        assert!(field.fee_associated);
    }

    fn post_fee(charged: U256, log: usize) -> Vec<StorageAction> {
        let max = U256::from(35_212);
        vec![
            StorageAction::Marker(FeeHook::PreTx {
                payer: Address::ZERO,
                token: Address::ZERO,
                amount: max,
            }),
            StorageAction::Marker(FeeHook::End),
            StorageAction::Marker(FeeHook::PostTx {
                refund: max - charged,
                log,
            }),
            StorageAction::Marker(FeeHook::End),
        ]
    }

    fn base_tx(calls: Vec<Call>) -> TempoTransaction {
        TempoTransaction {
            max_priority_fee_per_gas: 1_000_000_000_000,
            max_fee_per_gas: 1_000_000_000_000,
            gas_limit: 35_212,
            calls,
            ..Default::default()
        }
    }

    fn sign(tx: TempoTransaction) -> TempoTxEnvelope {
        tx.into_signed(Signature::test_signature().into()).into()
    }

    fn withdrawal_tx(nonce_key: u64, nonce: u64) -> TempoTxEnvelope {
        let call = Call::new(
            portal_address(1),
            Bytes::from(LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS),
        );
        sign(TempoTransaction {
            nonce_key: U256::from(nonce_key),
            nonce,
            ..base_tx(vec![call])
        })
    }

    fn keychain_withdrawal_tx() -> (TempoTxEnvelope, Address) {
        let tx = TempoTransaction {
            nonce: 7,
            ..base_tx(vec![Call::new(
                portal_address(1),
                Bytes::from(LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS),
            )])
        };
        let signer = tempo_primitives::test_utils::signers::<1>()[0].clone();
        let user = Address::repeat_byte(0x44);
        let signing_hash = KeychainVersion::V2.signing_hash(tx.signature_hash(), user);
        let signature = signer.sign_hash_sync(&signing_hash).unwrap();
        let tx = tx
            .into_signed(TempoSignature::Keychain(KeychainSignature::new(
                user,
                PrimitiveSignature::Secp256k1(signature),
            )))
            .into();
        (tx, signer.address())
    }

    fn field(kind: FieldKind, address: Option<Address>, slot: Option<U256>) -> Field {
        Field {
            kind,
            address,
            slot,
            fee_associated: false,
        }
    }

    fn fee_log(address: Address, amount: U256) -> Log {
        let data = ITIP20::Transfer {
            from: Address::ZERO,
            to: TIP_FEE_MANAGER_ADDRESS,
            amount,
        }
        .encode_log_data();
        Log { address, data }
    }

    fn set_logs(arm: &mut ObservedTx, logs: Vec<Log>, actions: Vec<StorageAction>) {
        arm.receipt_logs_hash = super::super::hash_logs(&logs);
        arm.fee_normalized = super::super::normalized_fee_transfer(&logs, &actions);
        (arm.receipt_logs, arm.actions) = (logs, actions);
    }

    fn tx_sender(tx: &TempoTxEnvelope) -> Option<Address> {
        tx.as_aa()
            .and_then(|aa| {
                aa.signature()
                    .as_configurable_account()
                    .map(|s| s.account())
            })
            .or_else(|| tx.recover_signer().ok())
    }

    fn tx_fixture(tx: &TempoTxEnvelope) -> (Expectation, Evidence) {
        let price = tx.effective_gas_price(None);
        let mut ev = evidence(1);
        let a = differs(&mut ev, 0, [21_000, 21_200]);
        let proxy = Some(keccak256(ZONE_PORTAL_PROXY_RUNTIME));
        a.real.outcome = (OUTCOME_STATUS_SUCCESS, "Success".into());
        a.shadow.outcome = (OUTCOME_STATUS_FAILED, "Revert".into());
        (a.real.target_code_hash, a.shadow.target_code_hash) = (proxy, proxy);
        (a.real.output_hash, a.shadow.output_hash) = (KECCAK256_EMPTY, KECCAK256_EMPTY);
        if let Some(sender) = tx_sender(tx) {
            a.shadow.changes = changes(sender, nonce_change(0, 1));
        }
        let (r_amt, s_amt) = (
            calc_gas_balance_spending(21_000, price),
            calc_gas_balance_spending(21_200, price),
        );
        set_logs(
            &mut a.real,
            vec![Log::empty(), fee_log(Address::ZERO, r_amt)],
            post_fee(r_amt, 1),
        );
        set_logs(
            &mut a.shadow,
            vec![fee_log(Address::ZERO, s_amt)],
            post_fee(s_amt, 0),
        );
        (rule("t15.legacy-withdrawal-selector-revert"), ev)
    }

    fn accepts_tx(rule: &Expectation, ev: &Evidence, tx: &TempoTxEnvelope, f: Field) -> bool {
        let ctx = Context {
            boundary: Boundary::Transaction(0),
            evidence: ev,
            watched: &BTreeMap::new(),
            base_fee: None,
            tx: Some(tx),
            sender: tx_sender(tx),
        };
        rule.accepts(&ctx, &f).is_some()
    }

    #[test]
    fn fee_state_accepts_call_writes_between_hooks_and_zero_refund() {
        let (mut ev, tx) = (evidence(1), sign(base_tx(vec![])));
        let slot = Address::ZERO.mapping_slot(tip20_slots::BALANCES);
        let (price, initial, max, call_spend) = (
            tx.effective_gas_price(Some(0)),
            U256::from(100_000),
            U256::from(35_212),
            U256::from(5_000),
        );
        {
            let a = differs(&mut ev, 0, [35_212, 21_000]);
            for (arm, gas, log) in [(&mut a.real, 35_212, 1), (&mut a.shadow, 21_000, 0)] {
                let (charged, debited) = (calc_gas_balance_spending(gas, price), initial - max);
                let after_call = debited - call_spend;
                arm.actions = post_fee(charged, log);
                arm.actions.insert(
                    1,
                    StorageAction::Sstore(Address::ZERO, slot, initial, debited),
                );
                arm.actions.insert(
                    3,
                    StorageAction::Sstore(Address::ZERO, slot, debited, after_call),
                );
                if charged < max {
                    arm.actions.insert(
                        5,
                        StorageAction::Sstore(
                            Address::ZERO,
                            slot,
                            after_call,
                            after_call + (max - charged),
                        ),
                    );
                }
                arm.fee_normalized = Some(B256::ZERO);
                arm.changes = changes(
                    Address::ZERO,
                    storage_change(slot, initial, initial - call_spend - charged),
                );
            }
        }
        let ctx = Context {
            boundary: Boundary::Transaction(0),
            evidence: &ev,
            watched: &BTreeMap::new(),
            base_fee: Some(0),
            tx: Some(&tx),
            sender: None,
        };
        let f = Field {
            fee_associated: true,
            ..field(FieldKind::Storage, Some(Address::ZERO), Some(slot))
        };
        assert!(FEE_STATE.accepts(&ctx, &f).is_some() && ctx.verified_fee_log_hashes().is_none());
        let TxEvidence::Differs(a) = &mut ev.txs[0] else {
            unreachable!();
        };
        let StorageAction::Sstore(_, _, _, after) = &mut a.shadow.actions[3] else {
            unreachable!();
        };
        *after += U256::ONE;
        let StorageAction::Sstore(_, _, before, after) = &mut a.shadow.actions[5] else {
            unreachable!();
        };
        *before += U256::ONE;
        *after += U256::ONE;
        a.shadow.changes = changes(
            Address::ZERO,
            storage_change(
                slot,
                initial,
                initial - call_spend - U256::from(21_000) + U256::ONE,
            ),
        );
        let ctx = Context {
            boundary: Boundary::Transaction(0),
            evidence: &ev,
            watched: &BTreeMap::new(),
            base_fee: Some(0),
            tx: Some(&tx),
            sender: None,
        };
        assert!(FEE_STATE.accepts(&ctx, &f).is_none());
    }

    #[test]
    fn fee_state_rejects_missing_validator_credit_without_refund() {
        let (mut ev, tx) = (evidence(1), sign(base_tx(vec![])));
        let slot = U256::from(77);
        let price = tx.effective_gas_price(Some(0));
        {
            let a = differs(&mut ev, 0, [21_000, 35_212]);
            for (arm, gas, log) in [(&mut a.real, 21_000, 1), (&mut a.shadow, 35_212, 0)] {
                let charged = calc_gas_balance_spending(gas, price);
                arm.actions = post_fee(charged, log);
                arm.actions.insert(
                    3,
                    StorageAction::Sstore(TIP_FEE_MANAGER_ADDRESS, slot, U256::ZERO, charged),
                );
                arm.fee_normalized = Some(B256::ZERO);
                arm.changes = changes(
                    TIP_FEE_MANAGER_ADDRESS,
                    storage_change(slot, U256::ZERO, charged),
                );
            }
        }
        let ctx = Context {
            boundary: Boundary::Transaction(0),
            evidence: &ev,
            watched: &BTreeMap::new(),
            base_fee: Some(0),
            tx: Some(&tx),
            sender: None,
        };
        let field = Field {
            fee_associated: true,
            ..field(
                FieldKind::Storage,
                Some(TIP_FEE_MANAGER_ADDRESS),
                Some(slot),
            )
        };
        assert!(FEE_STATE.accepts(&ctx, &field).is_some());

        let TxEvidence::Differs(a) = &mut ev.txs[0] else {
            unreachable!();
        };
        a.shadow.actions.remove(3);
        a.shadow.changes = changes(
            TIP_FEE_MANAGER_ADDRESS,
            storage_change(slot, U256::ZERO, U256::ZERO),
        );
        let ctx = Context {
            boundary: Boundary::Transaction(0),
            evidence: &ev,
            watched: &BTreeMap::new(),
            base_fee: Some(0),
            tx: Some(&tx),
            sender: None,
        };
        assert!(FEE_STATE.accepts(&ctx, &field).is_none());
    }

    #[test_case("ZONE_PORTAL_PROXY_RUNTIME", "same", "LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS" => "unknown variant `same`, expected `revert` or `success`")]
    #[test_case("ZONE_PORTAL_PROXY_RUNTIME", "revert", "UNKNOWN" => "unknown constant UNKNOWN")]
    #[test_case("UNKNOWN", "revert", "LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS" => "unknown constant UNKNOWN")]
    fn invalid_transaction_result_rule(target: &str, expected: &str, selector: &str) -> String {
        let json = format!(
            r#"[{{"id":"a","fork":"T15","kind":"transaction-result","target":"{target}","selector":"{selector}","expected":"{expected}"}}]"#
        );
        format!("{:#}", parse(TempoHardfork::T15, json.leak()).unwrap_err())
            .split(" at line ")
            .next()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn transaction_result_matching_and_targets() {
        use FieldKind::*;
        let tx = withdrawal_tx(0, 0);
        let (rule, mut ev) = tx_fixture(&tx);
        let (outcome, output) = (field(Outcome, None, None), field(Output, None, None));
        let call_tx = |calls| sign(base_tx(calls));
        assert!(accepts_tx(&rule, &ev, &tx, outcome) && accepts_tx(&rule, &ev, &tx, output));
        assert!(!accepts_tx(
            &rule,
            &ev,
            &tx,
            Field {
                fee_associated: true,
                ..outcome
            }
        ));
        assert!(!accepts_pre_block(
            &rule,
            &outcome,
            StepChanges::default(),
            StepChanges::default()
        ));

        let sel = Bytes::from(LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS);
        let call = Call::new(portal_address(1), sel.clone());
        let auth = TempoSignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::ZERO,
                address: Address::repeat_byte(8),
                nonce: 0,
            },
            Signature::test_signature().into(),
        );
        let key_auth =
            KeyAuthorization::unrestricted(0, SignatureType::Secp256k1, Address::repeat_byte(9))
                .into_signed(Signature::test_signature());
        for bad in [
            call_tx(vec![Call::new(portal_address(1), Bytes::from([0; 4]))]),
            call_tx(vec![
                call.clone(),
                Call::new(Address::repeat_byte(1), Bytes::new()),
            ]),
            sign(TempoTransaction {
                tempo_authorization_list: vec![auth],
                ..base_tx(vec![call.clone()])
            }),
            sign(TempoTransaction {
                key_authorization: Some(key_auth),
                ..base_tx(vec![call.clone()])
            }),
        ] {
            assert!(!accepts_tx(&rule, &ev, &bad, outcome));
        }

        // Contract target matches any address with matching runtime code hash on both arms.
        let other = call_tx(vec![Call::new(Address::repeat_byte(1), sel)]);
        assert!(accepts_tx(&rule, &tx_fixture(&other).1, &other, outcome));
        let proxy = Some(keccak256(ZONE_PORTAL_PROXY_RUNTIME));
        for (real_hash, shadow_hash) in [
            (None, proxy),
            (Some(B256::ZERO), proxy),
            (proxy, None),
            (proxy, Some(B256::ZERO)),
        ] {
            (
                arms(&mut ev).real.target_code_hash,
                arms(&mut ev).shadow.target_code_hash,
            ) = (real_hash, shadow_hash);
            assert!(!accepts_tx(&rule, &ev, &tx, outcome));
        }
        (
            arms(&mut ev).real.target_code_hash,
            arms(&mut ev).shadow.target_code_hash,
        ) = (proxy, proxy);
        shadow(&mut ev).outcome = (OUTCOME_STATUS_FAILED, "OutOfGas".into());
        assert!(!accepts_tx(&rule, &ev, &tx, outcome));
        shadow(&mut ev).outcome = (OUTCOME_STATUS_FAILED, "Revert".into());
        shadow(&mut ev).output_hash = B256::repeat_byte(1);
        assert!(!accepts_tx(&rule, &ev, &tx, output));

        // Address target matches exact address regardless of target_code_hash and allows omitting selector.
        let json = r#"[{"id":"a","fork":"T15","kind":"transaction-result","target":"ZONE_PORTAL_IMPL_ADDRESS","expected":"revert"}]"#;
        let addr_rule = &parse(TempoHardfork::T15, json).unwrap().0[0].1;
        let ok_tx = call_tx(vec![Call::new(
            ZONE_PORTAL_IMPL_ADDRESS,
            Bytes::from([1; 4]),
        )]);
        let bad_tx = call_tx(vec![Call::new(portal_address(1), Bytes::from([1; 4]))]);
        let mut addr_ev = tx_fixture(&ok_tx).1;
        (
            arms(&mut addr_ev).real.target_code_hash,
            arms(&mut addr_ev).shadow.target_code_hash,
        ) = (None, None);
        assert!(
            accepts_tx(addr_rule, &addr_ev, &ok_tx, outcome)
                && !accepts_tx(addr_rule, &addr_ev, &bad_tx, outcome)
        );

        // Zero-fee transactions require no fee hooks and only expected pre-call logs on the reverted arm.
        let zero_tx = sign(TempoTransaction {
            calls: vec![call],
            ..Default::default()
        });
        let mut zero_ev = tx_fixture(&zero_tx).1;
        set_logs(&mut arms(&mut zero_ev).real, vec![Log::empty()], vec![]);
        set_logs(&mut arms(&mut zero_ev).shadow, vec![], vec![]);
        assert!(accepts_tx(&rule, &zero_ev, &zero_tx, outcome));
        shadow(&mut zero_ev).receipt_logs = vec![Log::empty()];
        assert!(!accepts_tx(&rule, &zero_ev, &zero_tx, outcome));
    }

    #[test]
    fn transaction_result_state_validation_and_attribution() {
        use FieldKind::*;
        let tx = withdrawal_tx(0, 0);
        let (sender, other, slot) = (
            tx_sender(&tx).unwrap(),
            Address::repeat_byte(7),
            U256::from(8),
        );
        let outcome = field(Outcome, None, None);

        // Any unexpected reverted-arm state field rejects both the field and Outcome.
        for kind in [
            Existence,
            Balance,
            Nonce,
            Code,
            Extension,
            StorageReset,
            Storage,
        ] {
            let (rule, mut ev) = tx_fixture(&tx);
            let mut after = AccountInfo {
                balance: U256::from(u64::from(kind == Balance)),
                nonce: u64::from(kind == Nonce),
                ..Default::default()
            };
            if kind == Code {
                after.code_hash = B256::repeat_byte(1);
            }
            if kind == Extension {
                after.extension = AccountExtension::copy_from_slice(&[0x22; 32]);
            }
            shadow(&mut ev).changes.0.insert(
                other,
                AccountChange {
                    before: (kind != Existence).then_some(AccountInfo::default()),
                    after: Some(after),
                    storage_reset: kind == StorageReset,
                    storage: (kind == Storage)
                        .then_some((slot, (U256::ZERO, U256::ONE)))
                        .into_iter()
                        .collect(),
                },
            );
            let f = field(kind, Some(other), (kind == Storage).then_some(slot));
            assert!(!accepts_tx(&rule, &ev, &tx, f) && !accepts_tx(&rule, &ev, &tx, outcome));
        }

        // Unverified pre-call state (wrong nonce, sender reset, stray precompile storage) is rejected.
        let stray = || storage_change(U256::from(99), U256::ZERO, U256::ONE);
        for (addr, change) in [
            (sender, nonce_change(0, 2)),
            (
                sender,
                AccountChange {
                    storage_reset: true,
                    ..nonce_change(0, 1)
                },
            ),
            (NONCE_PRECOMPILE_ADDRESS, stray()),
            (CONFIGURABLE_ACCOUNT_ADDRESS, stray()),
        ] {
            let (rule, mut ev) = tx_fixture(&tx);
            shadow(&mut ev).changes.0.insert(addr, change);
            assert!(!accepts_tx(&rule, &ev, &tx, outcome));
        }

        // Leaked reverted-arm logs or writes matching canonical still produce Findings via Report.
        let mut blk = Block::default();
        blk.header.inner.base_fee_per_gas = Some(0);
        blk.body.transactions.push(tx.clone());
        let blk = RecoveredBlock::new_unhashed(blk, vec![sender]);
        let shadow_amt = calc_gas_balance_spending(21_200, tx.effective_gas_price(Some(0)));
        let (rule, mut log_ev) = tx_fixture(&tx);
        set_logs(
            shadow(&mut log_ev),
            vec![Log::empty(), fee_log(Address::ZERO, shadow_amt)],
            post_fee(shadow_amt, 1),
        );
        let (_, mut write_ev) = tx_fixture(&tx);
        let a = arms(&mut write_ev);
        for arm in [&mut a.real, &mut a.shadow] {
            arm.changes.0.insert(sender, nonce_change(0, 1));
            arm.changes
                .0
                .insert(other, storage_change(slot, U256::ZERO, U256::ONE));
        }
        for ev in [&log_ev, &write_ev] {
            let report = Report::analyze(ev, &[&rule], &blk, &BTreeMap::new());
            assert_eq!(
                (report.outcome(ev), report.samples[0].1.field.kind),
                (ReplayOutcome::Findings, Outcome)
            );
        }

        // Legitimate reverted-arm fee-hook storage, call credits to fee payer, and sender callback
        // nonces pass while pre-call fields stay excluded for both expected candidate outcomes.
        let real_amt = calc_gas_balance_spending(21_000, tx.effective_gas_price(Some(0)));
        let fee_slot = U256::from(9);
        let (initial, max, credit) = (U256::from(100_000), U256::from(35_212), U256::from(100));
        for canonical_reverts in [false, true] {
            let (mut rule, mut ev) = tx_fixture(&tx);
            let a = arms(&mut ev);
            a.shadow.actions.insert(
                3,
                StorageAction::Sstore(Address::ZERO, fee_slot, initial, initial - shadow_amt),
            );
            a.shadow.changes.0.insert(
                Address::ZERO,
                storage_change(fee_slot, initial, initial - shadow_amt),
            );
            a.real.actions.insert(
                3,
                StorageAction::Sstore(
                    Address::ZERO,
                    fee_slot,
                    initial - max + credit,
                    initial - real_amt + credit,
                ),
            );
            a.real.changes.0.insert(
                Address::ZERO,
                storage_change(fee_slot, initial, initial - real_amt + credit),
            );
            if canonical_reverts {
                if let Check::TransactionResult(e) = &mut rule.check {
                    e.expected = ExpectedOutcome::Success;
                }
                std::mem::swap(&mut a.real, &mut a.shadow);
            }
            let fee_storage = Field {
                fee_associated: true,
                ..field(Storage, Some(Address::ZERO), Some(fee_slot))
            };
            for (f, expected) in [
                (outcome, true),
                (fee_storage, true),
                (field(Balance, Some(other), None), true),
                (field(Nonce, Some(other), None), true),
                (field(Storage, Some(other), Some(slot)), true),
                (field(Nonce, Some(sender), None), false),
                (
                    field(Storage, Some(NONCE_PRECOMPILE_ADDRESS), Some(slot)),
                    false,
                ),
                (
                    field(Storage, Some(CONFIGURABLE_ACCOUNT_ADDRESS), Some(slot)),
                    false,
                ),
            ] {
                assert_eq!(accepts_tx(&rule, &ev, &tx, f), expected);
            }
            let succeeded = if canonical_reverts {
                &mut arms(&mut ev).shadow
            } else {
                &mut arms(&mut ev).real
            };
            succeeded.changes.0.insert(sender, nonce_change(0, 2));
            assert!(accepts_tx(
                &rule,
                &ev,
                &tx,
                field(Nonce, Some(sender), None)
            ));
        }

        // First-use configurable-account registration logs and state on both arms are accepted,
        // while registration fields remain excluded from call attribution.
        let config = ConfigurableAccountConfig {
            salt: B256::ZERO,
            version: 0,
            threshold: 1,
            owners: vec![ConfigurableAccountOwner {
                owner: Address::repeat_byte(9),
                weight: 1,
            }],
        };
        let account = config.derive_account().unwrap();
        let sig = ConfigurableAccountSignature::try_new(
            account,
            config,
            vec![PrimitiveSignature::Secp256k1(Signature::test_signature())],
        )
        .unwrap();
        let commitment = sig.config_commitment();
        let reg_log = Log {
            address: CONFIGURABLE_ACCOUNT_ADDRESS,
            data: registration_event(account, sig.config()).into_log_data(),
        };
        let ca_tx: TempoTxEnvelope = base_tx(vec![Call::new(
            portal_address(1),
            Bytes::from(LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS),
        )])
        .into_signed(TempoSignature::ConfigurableAccount(sig))
        .into();
        let (_, mut ca_ev) = tx_fixture(&ca_tx);
        let a = arms(&mut ca_ev);
        set_logs(
            &mut a.real,
            vec![
                reg_log.clone(),
                Log::empty(),
                fee_log(Address::ZERO, real_amt),
            ],
            post_fee(real_amt, 2),
        );
        set_logs(
            &mut a.shadow,
            vec![reg_log, fee_log(Address::ZERO, shadow_amt)],
            post_fee(shadow_amt, 1),
        );
        for arm in [&mut a.real, &mut a.shadow] {
            arm.actions.insert(
                2,
                StorageAction::ConfigCommitment(account, B256::ZERO, commitment),
            );
        }
        a.shadow.changes = changes(
            account,
            AccountChange {
                after: Some(AccountInfo {
                    nonce: 1,
                    code_hash: CONFIGURABLE_ACCOUNT_CODE_HASH,
                    extension: AccountExtension::from(encode_config_commitment(commitment)),
                    ..Default::default()
                }),
                storage_reset: true,
                ..Default::default()
            },
        );
        assert!(
            accepts_tx(&rule, &ca_ev, &ca_tx, outcome)
                && accepts_tx(&rule, &ca_ev, &ca_tx, field(ReceiptLogs, None, None))
        );
        for kind in [Existence, Code, Extension] {
            assert!(!accepts_tx(
                &rule,
                &ca_ev,
                &ca_tx,
                field(kind, Some(account), None)
            ));
        }
    }

    #[test_case(0, None => true)]
    #[test_case(0, Some("gas") => false)]
    #[test_case(0, Some("token") => false)]
    #[test_case(0, Some("missing") => false)]
    #[test_case(0, Some("state") => false)]
    #[test_case(2, None => true)]
    #[test_case(2, Some("extra") => false)]
    #[test_case(2, Some("missing") => false)]
    #[test_case(2, Some("state") => false)]
    #[test_case(2, Some("reordered") => false)]
    #[test_case(2, Some("malformed") => false)]
    fn transaction_result_receipt_logs(nonce_key: u64, fault: Option<&str>) -> bool {
        let tx = withdrawal_tx(nonce_key, 7);
        let (rule, mut ev) = tx_fixture(&tx);
        let (sender, price) = (tx_sender(&tx).unwrap(), tx.effective_gas_price(None));
        let real_amt = calc_gas_balance_spending(21_000, price);
        let shadow_amt =
            calc_gas_balance_spending(if fault == Some("gas") { 21_000 } else { 21_200 }, price);
        let token = if fault == Some("token") {
            Address::repeat_byte(9)
        } else {
            Address::ZERO
        };
        let nonce_log = (nonce_key != 0).then(|| Log {
            address: NONCE_PRECOMPILE_ADDRESS,
            data: INonce::NonceIncremented {
                account: sender,
                nonceKey: U256::from(nonce_key),
                newNonce: 8,
            }
            .encode_log_data(),
        });
        let mut real_logs: Vec<_> = nonce_log.clone().into_iter().collect();
        real_logs.extend([Log::empty(), fee_log(Address::ZERO, real_amt)]);
        let mut shadow_logs: Vec<_> = nonce_log
            .filter(|_| fault != Some("missing"))
            .into_iter()
            .collect();
        if fault == Some("extra") {
            shadow_logs.push(Log::empty());
        }
        if !(nonce_key == 0 && fault == Some("missing")) {
            shadow_logs.push(fee_log(token, shadow_amt));
        }
        if fault == Some("reordered") {
            shadow_logs.swap(0, 1);
        }
        if fault == Some("malformed") {
            let mut data = shadow_logs[0].data.data.to_vec();
            data[0] = 1;
            shadow_logs[0].data.data = data.into();
        }
        let fee_idx = if fault == Some("reordered") {
            0
        } else {
            shadow_logs.len().saturating_sub(1)
        };
        let mut shadow_actions = post_fee(shadow_amt, fee_idx);
        if let StorageAction::Marker(FeeHook::PreTx { token: t, .. }) = &mut shadow_actions[0] {
            *t = token;
        }
        let real_actions = post_fee(real_amt, real_logs.len() - 1);
        let a = arms(&mut ev);
        set_logs(&mut a.real, real_logs, real_actions);
        set_logs(&mut a.shadow, shadow_logs, shadow_actions);
        if fault == Some("state") {
            a.shadow.changes = StepChanges::default();
        } else if nonce_key == 0 {
            a.shadow.changes = changes(sender, nonce_change(7, 8));
        } else {
            let slot = U256::from(nonce_key).mapping_slot(sender.mapping_slot(U256::ZERO));
            a.shadow.changes = changes(
                NONCE_PRECOMPILE_ADDRESS,
                storage_change(slot, U256::from(7), U256::from(8)),
            );
            a.shadow.actions.insert(
                2,
                StorageAction::Sstore(NONCE_PRECOMPILE_ADDRESS, slot, U256::from(7), U256::from(8)),
            );
        }
        accepts_tx(&rule, &ev, &tx, field(FieldKind::ReceiptLogs, None, None))
    }

    #[test_case(None => true)]
    #[test_case(Some("sentinel") => true)]
    #[test_case(Some("missing") => false)]
    #[test_case(Some("altered") => false)]
    #[test_case(Some("remaining") => false)]
    #[test_case(Some("reordered") => false)]
    fn transaction_result_access_key_fee_spend(fault: Option<&str>) -> bool {
        let (tx, key_id) = keychain_withdrawal_tx();
        let (rule, mut ev) = tx_fixture(&tx);
        let sender = tx_sender(&tx).unwrap();
        let (price, max) = (tx.effective_gas_price(None), U256::from(35_212));
        let remaining = if fault == Some("sentinel") {
            U256::ZERO
        } else {
            U256::from(64_788)
        };
        let mut spend = IAccountKeychain::AccessKeySpend {
            account: sender,
            publicKey: key_id,
            token: Address::ZERO,
            amount: max,
            remainingLimit: remaining,
        };
        if fault == Some("altered") {
            spend.publicKey = Address::repeat_byte(0x55);
        } else if fault == Some("remaining") {
            spend.remainingLimit = U256::from(1);
        }
        let spend_log = Log {
            address: ACCOUNT_KEYCHAIN_ADDRESS,
            data: spend.encode_log_data(),
        };
        let real_amount = calc_gas_balance_spending(21_000, price);
        let failed_amount = calc_gas_balance_spending(21_200, price);
        let remaining_slot =
            AccountKeychain::spending_limit_remaining_slot(sender, key_id, Address::ZERO);
        let fee_log = |amount| Log {
            address: Address::ZERO,
            data: ITIP20::Transfer {
                from: sender,
                to: TIP_FEE_MANAGER_ADDRESS,
                amount,
            }
            .encode_log_data(),
        };
        let real_logs = vec![spend_log.clone(), fee_log(real_amount)];
        let mut failed_logs = if fault == Some("missing") {
            vec![fee_log(failed_amount)]
        } else {
            vec![spend_log, fee_log(failed_amount)]
        };
        if fault == Some("reordered") {
            failed_logs.swap(0, 1);
        }
        let fee_index = failed_logs.len() - 1 - usize::from(fault == Some("reordered"));
        let mut real_actions = post_fee(real_amount, 1);
        let mut failed_actions = post_fee(failed_amount, fee_index);
        for actions in [&mut real_actions, &mut failed_actions] {
            if let StorageAction::Marker(FeeHook::PreTx { payer, .. }) = &mut actions[0] {
                *payer = sender;
            }
            actions.insert(
                1,
                StorageAction::Sstore(
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    remaining_slot,
                    if fault == Some("sentinel") {
                        U256::ZERO
                    } else {
                        U256::from(100_000)
                    },
                    if fault == Some("sentinel") {
                        ZERO_PERIODIC_REMAINING_SENTINEL
                    } else {
                        remaining
                    },
                ),
            );
        }
        let arms = arms(&mut ev);
        set_logs(&mut arms.real, real_logs, real_actions);
        set_logs(&mut arms.shadow, failed_logs, failed_actions);
        arms.shadow.changes = changes(sender, nonce_change(7, 8));

        accepts_tx(&rule, &ev, &tx, field(FieldKind::ReceiptLogs, None, None))
    }
    #[test]
    fn only_verified_fee_amount_is_masked_in_ordered_receipt_logs() {
        let original = B256::repeat_byte(1);
        let changed = B256::repeat_byte(2);
        let normalized = B256::repeat_byte(3);
        let mut evidence = evidence(1);
        let arms = differs(&mut evidence, 0, [1_000, 1_200]);
        for (tx, amount, hash) in [
            (&mut arms.real, 1_000, original),
            (&mut arms.shadow, 1_200, changed),
        ] {
            tx.receipt_logs_hash = hash;
            tx.actions = post_fee(U256::from(amount), 0);
            tx.fee_normalized = Some(normalized);
        }
        let block = block(1);
        let report = |evidence: &Evidence| Report::analyze(evidence, &[], &block, &BTreeMap::new());
        assert_eq!(report(&evidence).outcome(&evidence), ReplayOutcome::Match);

        shadow(&mut evidence).fee_normalized = Some(B256::repeat_byte(4));
        assert_eq!(report(&evidence).unexplained, 1);
        shadow(&mut evidence).fee_normalized = Some(normalized);
        shadow(&mut evidence).actions = post_fee(U256::ZERO, 0);
        assert_eq!(report(&evidence).unexplained, 1);
        shadow(&mut evidence).actions = post_fee(U256::from(1_200), 1);
        assert_eq!(report(&evidence).unexplained, 1);
    }

    #[test]
    fn first_accepting_rule_owns_attribution() {
        let first = Expectation {
            id: "test.first-output",
            check: Check::Fn(|_, field| (field.kind == FieldKind::Output).then_some(())),
        };
        let second = Expectation {
            id: "test.second-output",
            check: Check::Fn(|_, field| (field.kind == FieldKind::Output).then_some(())),
        };
        let unreachable = Expectation {
            id: "must-not-run",
            check: Check::Fn(|_, _| panic!("already accepted")),
        };
        let mut evidence = evidence(1);
        differs(&mut evidence, 0, [21_000, 21_200])
            .shadow
            .output_hash = B256::repeat_byte(1);
        for rules in [
            [&first, &second, &unreachable],
            [&second, &first, &unreachable],
        ] {
            let report = Report::analyze(&evidence, &rules, &block(1), &BTreeMap::new());
            assert_eq!(report.unexplained, 0);
            assert_eq!(report.expected, [(rules[0].id, 1)].into());
        }
    }

    #[test]
    fn uncaptured_shadow_reads_are_inconclusive() {
        let mut evidence = evidence(2);
        evidence.txs[0] = TxEvidence::Failed(missing_account());
        let report = Report::analyze(&evidence, &[], &block(2), &BTreeMap::new());
        assert_eq!(report.unexplained, 0);
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Inconclusive);

        let evidence = Evidence {
            failure: Some(Failure {
                boundary: Boundary::PreBlock,
                error: missing_account(),
            }),
            ..Default::default()
        };
        let report = Report::analyze(&evidence, &[], &block(2), &BTreeMap::new());
        assert_eq!(report.boundaries_not_evaluated, 4);
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Inconclusive);
    }

    #[test_case(missing_account() => ReplayOutcome::Inconclusive)]
    #[test_case(eyre::eyre!("rejected") => ReplayOutcome::Findings)]
    fn watched_post_block_failure(error: eyre::Report) -> ReplayOutcome {
        let mut evidence = evidence(1);
        evidence.post_block = None;
        let evidence = evidence.fail(Boundary::PostBlock, error);
        let (report, outcome, verdicts) = watch(&evidence, &[], &block(1), [Address::ZERO]);
        assert_eq!(outcome, report.outcome(&evidence));
        assert_eq!(verdicts, [outcome]);
        outcome
    }

    #[test]
    fn rejected_shadow_tx_does_not_hide_later_transaction_findings() {
        let mut evidence = evidence(2);
        evidence.txs[0] = TxEvidence::Failed(eyre::eyre!("rejected"));
        differs(&mut evidence, 1, [21_000, 21_000]).shadow.outcome = (1, "Revert".into());

        let report = Report::analyze(&evidence, &[], &block(2), &BTreeMap::new());

        assert_eq!(report.unexplained, 2);
        assert_eq!(report.boundaries_evaluated, 4);
        assert_eq!(report.boundaries_not_evaluated, 0);
        assert_eq!(report.samples[0].1.field.kind, FieldKind::Execution);
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Findings);
    }

    #[test]
    fn created_code_is_compared_even_when_both_accounts_are_created() {
        let mut evidence = evidence(1);
        let arms = differs(&mut evidence, 0, [21_000, 21_000]);
        for (tx, hash) in [
            (&mut arms.real, B256::repeat_byte(1)),
            (&mut arms.shadow, B256::repeat_byte(2)),
        ] {
            tx.changes = changes(Address::ZERO, code_change(None, hash));
        }
        let report = Report::analyze(&evidence, &[], &block(1), &BTreeMap::new());
        assert_eq!(report.unexplained, 1);
        assert_eq!(report.samples[0].1.field.kind, FieldKind::Code);
    }

    #[test]
    fn canonical_touches_inherit_the_worst_transaction_issue() {
        let [read, removed, slot, rejected] = [1, 2, 3, 4].map(Address::repeat_byte);
        let mut watched = [read, removed, slot, rejected, Address::ZERO]
            .map(|address| (address, ReplayOutcome::Match))
            .into();
        let mut evidence = evidence(4);
        differs(&mut evidence, 0, [21_000, 21_000]).shadow.outcome = (1, "Revert".into());
        let keys = Keys {
            accounts: [read].into(),
            ..Default::default()
        };
        let change = Change {
            info: None,
            created: false,
            storage: Default::default(),
            code: None,
        };
        let delta = Delta(vec![[(removed.into_array(), change)].into()]);
        evidence.record_touches(0, keys, &delta, &watched);
        evidence.txs[2] = TxEvidence::Failed(missing_account());
        let keys = Keys {
            accounts: [read, rejected].into(),
            storage: [(slot, U256::ZERO)].into(),
            ..Default::default()
        };
        evidence.record_touches(2, keys, &Delta::default(), &watched);
        evidence.txs[3] = TxEvidence::Failed(eyre::eyre!("rejected"));
        evidence.touched.insert(3, [rejected].into());

        let report = Report::analyze(&evidence, &[], &block(4), &watched);
        assert_eq!(report.outcome(&evidence), ReplayOutcome::Findings);
        assert_eq!(
            report.watched_outcome(&evidence, &mut watched),
            ReplayOutcome::Findings
        );
        assert_eq!(watched[&read], ReplayOutcome::Findings);
        assert_eq!(watched[&removed], ReplayOutcome::Findings);
        assert_eq!(watched[&slot], ReplayOutcome::Inconclusive);
        assert_eq!(watched[&rejected], ReplayOutcome::Findings);
        assert_eq!(watched[&Address::ZERO], ReplayOutcome::Match);
        let (_, outcome, _) = watch(&evidence, &[], &block(4), [Address::ZERO]);
        assert_eq!(outcome, ReplayOutcome::Match);
    }

    #[test]
    fn sampling_does_not_truncate_counts() {
        let mut evidence = evidence(20);
        for index in 0..20 {
            differs(&mut evidence, index, [21_000, 21_000])
                .shadow
                .output_hash = B256::repeat_byte(1);
        }
        evidence.touched.insert(19, [Address::ZERO].into());
        let (report, outcome, _) = watch(&evidence, &[], &block(20), [Address::ZERO]);
        assert_eq!(outcome, ReplayOutcome::Findings);
        assert_eq!(report.unexplained, 20);
        assert_eq!(report.samples.len(), MAX_SAMPLES);
        assert_eq!(report.boundaries_evaluated, 22);
    }

    #[test]
    fn storage_reset_is_compared_without_enumerated_slots() {
        let mut evidence = evidence(2);
        differs(&mut evidence, 0, [21_000, 21_000]).shadow.changes = changes(
            Address::ZERO,
            AccountChange {
                before: Some(AccountInfo::default()),
                after: Some(AccountInfo::default()),
                storage_reset: true,
                ..Default::default()
            },
        );
        let (report, outcome, verdicts) = watch(&evidence, &[], &block(2), [Address::ZERO]);
        assert_eq!(report.unexplained, 1);
        assert_eq!(report.samples[0].1.field.kind, FieldKind::StorageReset);
        assert_eq!(outcome, ReplayOutcome::Findings);
        assert_eq!(verdicts, [ReplayOutcome::Findings]);
    }
}

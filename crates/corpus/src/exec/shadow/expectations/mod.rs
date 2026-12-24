//! Reviewed baseline and fork-specific expectations for shadow replay.
//!
//! Checks receive one difference, not a transaction, and accept it or leave it unexplained. Fork
//! rules come from one JSON file per candidate hardfork, compiled into the binary.

use super::{
    Arms, Boundary, Evidence, ObservedTx, ReplayOutcome, TxEvidence,
    analysis::Field,
    fees::{PostTxFee, fee_hook_slot_change, post_tx_fee},
};
use crate::types::{OUTCOME_STATUS_FAILED, OUTCOME_STATUS_SUCCESS};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, keccak256};
use alloy_sol_types::SolCall as _;
use eyre::{OptionExt as _, WrapErr as _};
use serde::{Deserialize, Deserializer, de::Error as _};
use std::collections::{BTreeMap, HashSet};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, NONCE_PRECOMPILE_ADDRESS,
        ZONE_PORTAL_IMPL_ADDRESS,
    },
    zones::{
        LegacyZonePortal, T13_ZONE_PORTAL_RUNTIME, T14_ZONE_PORTAL_RUNTIME, T15_ZONE_PORTAL_RUNTIME,
    },
};
use tempo_precompiles::{storage::StorageAction, tip_fee_manager::amm::compute_amount_out};
use tempo_primitives::{
    TempoAddressExt, TempoTxEnvelope,
    transaction::{TEMPO_EXPIRING_NONCE_KEY, calc_gas_balance_spending},
};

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
            Check::TransactionResult(expected) => {
                if !matches!(ctx.boundary, Boundary::Transaction(_)) || field.fee_associated {
                    return None;
                }
                let tx = ctx.tx?;
                // `to()` and `input()` expose only the first call in an AA batch.
                if tx.calls().nth(1).is_some() {
                    return None;
                }
                let target = tx.to()?;
                let target_matches = match expected.target {
                    // The ZoneFactory only allocates u32 zone IDs.
                    TransactionTarget::ZonePortal => target
                        .zone_portal_id()
                        .is_some_and(|id| u32::try_from(id).is_ok()),
                };
                if !target_matches
                    || tx.input().get(..expected.selector.len())? != expected.selector
                {
                    return None;
                }
                let (real, shadow) = ctx.observed_txs()?;
                if !matches_transaction_result(real, &expected.canonical)
                    || !matches_transaction_result(shadow, &expected.shadow)
                {
                    return None;
                }
                if matches!(field.name, "outcome" | "output") {
                    return Some(());
                }
                let failed = match (expected.canonical.status, expected.shadow.status) {
                    (TransactionStatus::Revert, TransactionStatus::Success) => real,
                    (TransactionStatus::Success, TransactionStatus::Revert) => shadow,
                    _ => return None,
                };
                if field.name == "receipt_logs" {
                    let nonce_key = tx
                        .nonce_key_ref()
                        .filter(|key| !key.is_zero() && **key != TEMPO_EXPIRING_NONCE_KEY);
                    if let Some(nonce_key) = nonce_key {
                        let expected_nonce_increment =
                            (ctx.sender?, *nonce_key, tx.nonce().checked_add(1)?);
                        if failed.receipt_log_count != 2
                            || real.nonce_increment_count != 1
                            || shadow.nonce_increment_count != 1
                            || real.nonce_increment != Some(expected_nonce_increment)
                            || shadow.nonce_increment != Some(expected_nonce_increment)
                        {
                            return None;
                        }
                    } else if failed.receipt_log_count != 1 {
                        return None;
                    }
                    return ctx.verified_fee_transfers(real, shadow).map(|_| ());
                }
                let address = field.address?;
                if field.name == "nonce" && address == ctx.sender? {
                    return None;
                }
                if matches!(field.name, "existence" | "nonce" | "code")
                    && (tx.authorization_list().is_some_and(|authorizations| {
                        authorizations.iter().any(|authorization| {
                            authorization
                                .recover_authority()
                                .is_ok_and(|authority| authority == address)
                        })
                    }) || tx.tempo_authorization_list().is_some_and(|authorizations| {
                        authorizations.iter().any(|authorization| {
                            authorization
                                .recover_authority()
                                .is_ok_and(|authority| authority == address)
                        })
                    }))
                {
                    return None;
                }
                if field.name == "storage" {
                    let aa = tx.as_aa();
                    let pre_execution_storage = (address == NONCE_PRECOMPILE_ADDRESS
                        && tx.nonce_key_ref().is_some_and(|key| !key.is_zero()))
                        || (address == ACCOUNT_KEYCHAIN_ADDRESS
                            && aa.is_some_and(|aa| aa.tx().key_authorization.is_some()))
                        || (address == CONFIGURABLE_ACCOUNT_ADDRESS
                            && aa.is_some_and(|aa| {
                                aa.signature().is_or_wraps_configurable_account()
                                    || aa.tx().key_authorization.as_ref().is_some_and(|auth| {
                                        auth.signature().is_configurable_account()
                                    })
                                    || aa
                                        .tx()
                                        .tempo_authorization_list
                                        .iter()
                                        .any(|auth| auth.signature().is_configurable_account())
                            }));
                    if pre_execution_storage {
                        return None;
                    }
                }
                let account = failed.changes.account(address);
                return match field.name {
                    "existence" => account
                        .0
                        .is_none_or(|account| account.before.is_some() == account.after.is_some())
                        .then_some(()),
                    "balance" => account.info(|info| info.balance).is_none().then_some(()),
                    "nonce" => account.info(|info| info.nonce).is_none().then_some(()),
                    "code" => account.info(|info| info.code_hash).is_none().then_some(()),
                    "storage_reset" => account
                        .0
                        .is_none_or(|account| !account.storage_reset)
                        .then_some(()),
                    "storage" => (account.0.is_none_or(|account| !account.storage_reset)
                        && account.storage(field.slot?).is_none())
                    .then_some(()),
                    _ => None,
                };
            }
            Check::SkipHeaderChecks => return None,
            Check::RuntimeUpgrade(upgrades) => upgrades,
        };
        if ctx.boundary != Boundary::PreBlock || field.name != "code" || field.slot.is_some() {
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

    /// Returns both fee transfers when each hook charge matches gas and its receipt log is valid.
    fn verified_fee_transfers<'a>(
        &self,
        real: &'a ObservedTx,
        shadow: &'a ObservedTx,
    ) -> Option<(PostTxFee<'a>, PostTxFee<'a>)> {
        let (real_fee, shadow_fee) = (post_tx_fee(&real.actions)?, post_tx_fee(&shadow.actions)?);
        let price = self.tx?.effective_gas_price(self.base_fee);
        (real.fee_normalized.is_some()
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

/// The transaction result an expectation attributes on each execution arm.
#[derive(Debug)]
pub(crate) struct TransactionResultExpectation {
    target: TransactionTarget,
    selector: [u8; 4],
    canonical: ExpectedTransactionResult,
    shadow: ExpectedTransactionResult,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum TransactionTarget {
    ZonePortal,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedTransactionResult {
    status: TransactionStatus,
    output: TransactionOutput,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum TransactionStatus {
    Success,
    Revert,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum TransactionOutput {
    Empty,
}

fn matches_transaction_result(observed: &ObservedTx, expected: &ExpectedTransactionResult) -> bool {
    let status_matches = match expected.status {
        TransactionStatus::Success => observed.outcome.0 == OUTCOME_STATUS_SUCCESS,
        TransactionStatus::Revert => {
            observed.outcome.0 == OUTCOME_STATUS_FAILED && observed.outcome.1 == "Revert"
        }
    };
    let output_matches = match expected.output {
        TransactionOutput::Empty => observed.output_hash == KECCAK256_EMPTY,
    };
    status_matches && output_matches
}

/// Accepts only the storage effect of a verified, gas-derived post-transaction fee hook.
static FEE_STATE: Expectation = Expectation {
    id: "fee.post-tx-state",
    check: Check::Fn(|ctx, field| {
        if field.name != "storage" || !field.fee_associated {
            return None;
        }
        let (address, slot) = (field.address?, field.slot?);
        let (real, shadow) = ctx.observed_txs()?;
        let (real_fee, shadow_fee) = ctx.verified_fee_transfers(real, shadow)?;
        if (real_fee.token, real_fee.payer, real_fee.max)
            != (shadow_fee.token, shadow_fee.payer, shadow_fee.max)
        {
            return None;
        }
        // A different fee route cannot be inferred from a changed fee amount alone.
        let route = |actions: &[StorageAction], mut amount: U256| -> Option<Vec<U256>> {
            let mut keys = Vec::new();
            for action in actions {
                if let StorageAction::FeeAmmSwap(key, _, amount_in) = action {
                    if *amount_in != amount || keys.len() == 2 {
                        return None;
                    }
                    keys.push(*key);
                    amount = compute_amount_out(amount).ok()?;
                }
            }
            Some(keys)
        };
        if route(real_fee.actions, real_fee.charged)?
            != route(shadow_fee.actions, shadow_fee.charged)?
        {
            return None;
        }
        let (real_before, real_after) = fee_hook_slot_change(real_fee.actions, address, slot)?;
        let (shadow_before, shadow_after) =
            fee_hook_slot_change(shadow_fee.actions, address, slot)?;
        // Compare application state at hook entry, not merely the transaction's initial state.
        if real_before != shadow_before {
            return None;
        }
        let real_net = real.changes.account(address).storage(slot)?;
        let shadow_net = shadow.changes.account(address).storage(slot)?;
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
                canonical,
                shadow,
            } => (
                id,
                fork,
                Check::TransactionResult(TransactionResultExpectation {
                    target,
                    selector,
                    canonical,
                    shadow,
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
        #[serde(deserialize_with = "selector")]
        selector: [u8; 4],
        canonical: ExpectedTransactionResult,
        shadow: ExpectedTransactionResult,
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

fn selector<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 4], D::Error> {
    match <&str>::deserialize(deserializer)? {
        "LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS" => {
            Ok(LegacyZonePortal::processWithdrawalsCall::SELECTOR)
        }
        name => Err(D::Error::custom(format!("unknown selector {name}"))),
    }
}

named_constants!(address -> Address = Address::from { ZONE_PORTAL_IMPL_ADDRESS });

named_constants!(runtime -> B256 = keccak256 {
    T13_ZONE_PORTAL_RUNTIME,
    T14_ZONE_PORTAL_RUNTIME,
    T15_ZONE_PORTAL_RUNTIME,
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
    use alloy_primitives::{Address, Bytes, KECCAK256_EMPTY, Signature, address};
    use alloy_sol_types::SolEvent as _;
    use evm2::evm::AccountInfo;
    use tempo_contracts::{
        precompiles::{INonce, ZONE_VERIFIER_ADDRESS},
        zones::{T13_ZONE_VERIFIER_RUNTIME, ZONE_PORTAL_RUNTIME},
    };
    use tempo_precompiles::storage::FeeHook;
    use tempo_primitives::{
        TempoTransaction,
        transaction::{
            Call, ConfigurableAccountConfig, ConfigurableAccountOwner,
            ConfigurableAccountSignature, KeyAuthorization, PrimitiveSignature, SignatureType,
            TempoSignature, TempoSignedAuthorization,
        },
    };
    use test_case::test_case;

    fn changes(address: Address, change: AccountChange) -> StepChanges {
        StepChanges([(address, change)].into())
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
            name: "code",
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
        block.body.transactions = vec![signed_tx(vec![]); txs];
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

    fn shadow(evidence: &mut Evidence) -> &mut ObservedTx {
        match &mut evidence.txs[0] {
            TxEvidence::Differs(arms) => &mut arms.shadow,
            _ => unreachable!("set above"),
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
        assert_eq!(field.name, "storage");
        assert_eq!(field.address, Some(Address::ZERO));
        assert_eq!(field.slot, Some(U256::ZERO));
        assert!(field.fee_associated);
    }

    #[test]
    fn fee_state_accepts_verified_transfers_at_different_log_positions() {
        let mut evidence = evidence(1);
        let gas = [21_200, 21_000];
        let tx = signed_tx(vec![]);
        let price = tx.effective_gas_price(Some(0));
        let charges = gas.map(|gas| calc_gas_balance_spending(gas, price));
        let maximum = charges[0];
        let before = U256::MAX;
        let slot = U256::ZERO;
        let arms = differs(&mut evidence, 0, gas);
        for (arm, charged, log) in [
            (&mut arms.real, charges[0], 1),
            (&mut arms.shadow, charges[1], 0),
        ] {
            arm.actions = vec![
                StorageAction::Marker(FeeHook::PreTx {
                    payer: Address::ZERO,
                    token: Address::ZERO,
                    amount: maximum,
                }),
                StorageAction::Marker(FeeHook::End),
                StorageAction::Marker(FeeHook::PostTx {
                    refund: maximum - charged,
                    log,
                }),
                StorageAction::Sstore(Address::ZERO, slot, before, before - charged),
                StorageAction::Marker(FeeHook::End),
            ];
            arm.fee_normalized = Some(B256::ZERO);
            arm.changes = changes(
                Address::ZERO,
                AccountChange {
                    before: Some(AccountInfo::default()),
                    after: Some(AccountInfo::default()),
                    storage: [(slot, (before, before - charged))].into(),
                    ..Default::default()
                },
            );
        }
        let context = Context {
            boundary: Boundary::Transaction(0),
            evidence: &evidence,
            watched: &BTreeMap::new(),
            base_fee: Some(0),
            tx: Some(&tx),
            sender: None,
        };
        let field = Field {
            name: "storage",
            address: Some(Address::ZERO),
            slot: Some(slot),
            fee_associated: true,
        };

        assert!(FEE_STATE.accepts(&context, &field).is_some());
        assert!(context.verified_fee_log_hashes().is_none());
    }

    fn post_fee(charged: U256, log: usize) -> Vec<StorageAction> {
        vec![
            StorageAction::Marker(FeeHook::PreTx {
                payer: Address::ZERO,
                token: Address::ZERO,
                amount: charged,
            }),
            StorageAction::Marker(FeeHook::End),
            StorageAction::Marker(FeeHook::PostTx {
                refund: U256::ZERO,
                log,
            }),
            StorageAction::Marker(FeeHook::End),
        ]
    }

    fn signed_tx(calls: Vec<Call>) -> TempoTxEnvelope {
        signed_tx_with_nonce_key(calls, U256::ZERO, 0)
    }

    fn signed_tx_with_nonce_key(calls: Vec<Call>, nonce_key: U256, nonce: u64) -> TempoTxEnvelope {
        TempoTransaction {
            max_priority_fee_per_gas: 1_000_000_000_000,
            max_fee_per_gas: 1_000_000_000_000,
            gas_limit: 35_212,
            calls,
            nonce_key,
            nonce,
            ..Default::default()
        }
        .into_signed(Signature::test_signature().into())
        .into()
    }

    fn transaction_result_fixture() -> (Expectation, Evidence, TempoTxEnvelope) {
        let expectation = rule("t15.legacy-withdrawal-selector-revert");
        let tx = withdrawal_tx(U256::ZERO, 0);
        let mut evidence = evidence(1);
        let arms = differs(&mut evidence, 0, [21_000, 21_200]);
        arms.real.outcome = (0, "Success".into());
        arms.shadow.outcome = (1, "Revert".into());
        arms.real.output_hash = keccak256([]);
        arms.shadow.output_hash = keccak256([]);
        (expectation, evidence, tx)
    }

    fn withdrawal_tx(nonce_key: U256, nonce: u64) -> TempoTxEnvelope {
        signed_tx_with_nonce_key(
            vec![Call::new(
                address!("0x5AD0000000000000000000000000000000000001"),
                Bytes::from(LegacyZonePortal::processWithdrawalsCall::SELECTOR),
            )],
            nonce_key,
            nonce,
        )
    }

    fn transaction_result_rejects_storage_change(tx: &TempoTxEnvelope, address: Address) -> bool {
        let (expectation, mut evidence, _) = transaction_result_fixture();
        let slot = U256::from(8);
        if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
            arms.real.changes = changes(
                address,
                AccountChange {
                    storage: [(slot, (U256::ZERO, U256::ONE))].into(),
                    ..Default::default()
                },
            );
        }
        !accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            tx,
            &Field {
                name: "storage",
                address: Some(address),
                slot: Some(slot),
                fee_associated: false,
            },
        )
    }

    fn accepts_transaction_result_rule(
        expectation: &Expectation,
        evidence: &Evidence,
        boundary: Boundary,
        tx: &TempoTxEnvelope,
        field: &Field,
    ) -> bool {
        let context = Context {
            boundary,
            evidence,
            watched: &BTreeMap::new(),
            base_fee: None,
            tx: Some(tx),
            sender: tx.recover_signer().ok(),
        };
        expectation.accepts(&context, field).is_some()
    }

    #[test_case("outcome")]
    #[test_case("output")]
    fn transaction_result_expectation_matches_configured_single_call_and_results(
        name: &'static str,
    ) {
        let (expectation, evidence, tx) = transaction_result_fixture();
        let field = Field {
            name,
            address: None,
            slot: None,
            fee_associated: false,
        };
        assert!(accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &field
        ));
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::PreBlock,
            &tx,
            &field
        ));
    }

    #[test]
    fn transaction_result_expectation_rejects_mismatched_calls_and_results() {
        let (expectation, mut evidence, tx) = transaction_result_fixture();
        let target = address!("0x5AD0000000000000000000000000000000000001");
        let selector = LegacyZonePortal::processWithdrawalsCall::SELECTOR;
        let field = Field {
            name: "outcome",
            address: None,
            slot: None,
            fee_associated: false,
        };
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                fee_associated: true,
                ..field
            }
        ));
        let wrong_target = signed_tx(vec![Call::new(
            Address::repeat_byte(1),
            Bytes::from(selector),
        )]);
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &wrong_target,
            &field
        ));
        let wrong_selector = signed_tx(vec![Call::new(target, Bytes::from([0, 0, 0, 0]))]);
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &wrong_selector,
            &field
        ));
        let batch = signed_tx(vec![
            Call::new(target, Bytes::from(selector)),
            Call::new(Address::repeat_byte(1), Bytes::new()),
        ]);
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &batch,
            &field
        ));
        let invalid_portal = signed_tx(vec![Call::new(
            address!("0x5AD000000000000000000000ffffffffffffffff"),
            Bytes::from(selector),
        )]);
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &invalid_portal,
            &field
        ));
        shadow(&mut evidence).outcome = (1, "OutOfGas".into());
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &field
        ));
        shadow(&mut evidence).outcome = (1, "Revert".into());
        shadow(&mut evidence).output_hash = B256::repeat_byte(1);
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                name: "output",
                ..field
            }
        ));
    }

    #[test_case("existence")]
    #[test_case("balance")]
    #[test_case("nonce")]
    #[test_case("code")]
    #[test_case("storage_reset")]
    #[test_case("storage")]
    fn transaction_result_expectation_rejects_reverted_arm_state_changes(name: &'static str) {
        let (expectation, mut evidence, tx) = transaction_result_fixture();
        let address = Address::repeat_byte(7);
        let slot = U256::from(8);
        let after = match name {
            "balance" => AccountInfo {
                balance: U256::ONE,
                ..Default::default()
            },
            "nonce" => AccountInfo {
                nonce: 1,
                ..Default::default()
            },
            "code" => AccountInfo {
                code_hash: B256::repeat_byte(1),
                ..Default::default()
            },
            _ => AccountInfo::default(),
        };
        shadow(&mut evidence).changes = changes(
            address,
            AccountChange {
                before: (name != "existence").then_some(AccountInfo::default()),
                after: Some(after),
                storage_reset: name == "storage_reset",
                storage: if name == "storage" {
                    [(slot, (U256::ZERO, U256::ONE))].into()
                } else {
                    BTreeMap::new()
                },
            },
        );
        let field = Field {
            name,
            address: Some(address),
            slot: (name == "storage").then_some(slot),
            fee_associated: false,
        };
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &field
        ));
    }

    #[test]
    fn transaction_result_expectation_keeps_sender_nonce_differences_unexplained() {
        let (expectation, mut evidence, tx) = transaction_result_fixture();
        let sender = tx.recover_signer().unwrap();
        if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
            arms.real.changes = changes(
                sender,
                AccountChange {
                    before: Some(AccountInfo {
                        nonce: 7,
                        ..Default::default()
                    }),
                    after: Some(AccountInfo {
                        nonce: 8,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
        }
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                name: "nonce",
                address: Some(sender),
                slot: None,
                fee_associated: false,
            }
        ));
    }

    #[test]
    fn transaction_result_expectation_rejects_pre_execution_storage_changes() {
        assert!(transaction_result_rejects_storage_change(
            &withdrawal_tx(U256::from(2), 7),
            NONCE_PRECOMPILE_ADDRESS
        ));
        let key_authorization =
            KeyAuthorization::unrestricted(0, SignatureType::Secp256k1, Address::repeat_byte(9))
                .into_signed(Signature::test_signature());
        let tx = TempoTransaction {
            calls: vec![Call::new(
                address!("0x5AD0000000000000000000000000000000000001"),
                Bytes::from(LegacyZonePortal::processWithdrawalsCall::SELECTOR),
            )],
            key_authorization: Some(key_authorization),
            ..Default::default()
        }
        .into_signed(Signature::test_signature().into())
        .into();
        assert!(transaction_result_rejects_storage_change(
            &tx,
            ACCOUNT_KEYCHAIN_ADDRESS
        ));
        let config = ConfigurableAccountConfig {
            salt: B256::ZERO,
            version: 0,
            threshold: 1,
            owners: vec![ConfigurableAccountOwner {
                owner: Address::repeat_byte(9),
                weight: 1,
            }],
        };
        let signature = ConfigurableAccountSignature::try_new(
            Address::repeat_byte(8),
            config,
            vec![PrimitiveSignature::Secp256k1(Signature::test_signature())],
        )
        .unwrap();
        let tx = TempoTransaction {
            calls: vec![Call::new(
                address!("0x5AD0000000000000000000000000000000000001"),
                Bytes::from(LegacyZonePortal::processWithdrawalsCall::SELECTOR),
            )],
            ..Default::default()
        }
        .into_signed(TempoSignature::ConfigurableAccount(signature))
        .into();
        assert!(transaction_result_rejects_storage_change(
            &tx,
            CONFIGURABLE_ACCOUNT_ADDRESS
        ));
    }

    #[test]
    fn transaction_result_expectation_rejects_pre_execution_authorization_changes() {
        let authorization = TempoSignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::ZERO,
                address: Address::repeat_byte(8),
                nonce: 0,
            },
            Signature::test_signature().into(),
        );
        let authority = authorization.recover_authority().unwrap();
        let tx = TempoTransaction {
            calls: vec![Call::new(
                address!("0x5AD0000000000000000000000000000000000001"),
                Bytes::from(LegacyZonePortal::processWithdrawalsCall::SELECTOR),
            )],
            tempo_authorization_list: vec![authorization],
            ..Default::default()
        }
        .into_signed(Signature::test_signature().into())
        .into();
        let (expectation, mut evidence, _) = transaction_result_fixture();
        if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
            arms.real.changes = changes(
                authority,
                AccountChange {
                    before: Some(AccountInfo::default()),
                    after: Some(AccountInfo {
                        nonce: 1,
                        code_hash: B256::repeat_byte(1),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
        }
        for name in ["nonce", "code"] {
            assert!(!accepts_transaction_result_rule(
                &expectation,
                &evidence,
                Boundary::Transaction(0),
                &tx,
                &Field {
                    name,
                    address: Some(authority),
                    slot: None,
                    fee_associated: false,
                }
            ));
        }
    }

    #[test]
    fn transaction_result_expectation_attributes_non_sender_nonce_differences() {
        let (expectation, mut evidence, tx) = transaction_result_fixture();
        let address = Address::repeat_byte(7);
        if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
            arms.real.changes = changes(
                address,
                AccountChange {
                    before: Some(AccountInfo {
                        nonce: 7,
                        ..Default::default()
                    }),
                    after: Some(AccountInfo {
                        nonce: 8,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
        }
        assert!(accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                name: "nonce",
                address: Some(address),
                slot: None,
                fee_associated: false,
            }
        ));
    }

    #[test_case(false)]
    #[test_case(true)]
    fn transaction_result_expectation_only_attributes_success_arm_state_changes(
        canonical_reverts: bool,
    ) {
        let (mut expectation, mut evidence, tx) = transaction_result_fixture();
        if let Check::TransactionResult(expected) = &mut expectation.check {
            expected.canonical.status = if canonical_reverts {
                TransactionStatus::Revert
            } else {
                TransactionStatus::Success
            };
            expected.shadow.status = if canonical_reverts {
                TransactionStatus::Success
            } else {
                TransactionStatus::Revert
            };
        }
        let address = Address::repeat_byte(7);
        let balance_change = |balance| {
            changes(
                address,
                AccountChange {
                    before: Some(AccountInfo::default()),
                    after: Some(AccountInfo {
                        balance,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
        };
        if canonical_reverts {
            if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
                arms.real.outcome = (1, "Revert".into());
                arms.shadow.outcome = (0, "Success".into());
                arms.shadow.changes = balance_change(U256::ONE);
            }
        } else {
            if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
                arms.real.changes = balance_change(U256::ONE);
            }
        }
        let field = Field {
            name: "balance",
            address: Some(address),
            slot: None,
            fee_associated: false,
        };
        assert!(accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &field
        ));
        if let TxEvidence::Differs(arms) = &mut evidence.txs[0] {
            if canonical_reverts {
                arms.real.changes = balance_change(U256::from(2));
            } else {
                arms.shadow.changes = balance_change(U256::from(2));
            }
        }
        assert!(!accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &field
        ));
    }

    #[test_case(0, false => false)]
    #[test_case(1, false => false)]
    #[test_case(2, true => false)]
    fn transaction_result_expectation_rejects_missing_or_extra_revert_logs(
        count: usize,
        has_normalized_fee: bool,
    ) -> bool {
        let (expectation, mut evidence, tx) = transaction_result_fixture();
        shadow(&mut evidence).receipt_log_count = count;
        shadow(&mut evidence).fee_normalized = has_normalized_fee.then_some(B256::ZERO);
        accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                name: "receipt_logs",
                address: None,
                slot: None,
                fee_associated: false,
            },
        )
    }

    #[test_case(true => true)]
    #[test_case(false => false)]
    fn transaction_result_expectation_requires_gas_verified_revert_fee_log(
        fee_matches_gas: bool,
    ) -> bool {
        let (expectation, mut evidence, tx) = transaction_result_fixture();
        let price = tx.effective_gas_price(None);
        let real_amount = calc_gas_balance_spending(21_000, price);
        let shadow_amount =
            calc_gas_balance_spending(if fee_matches_gas { 21_200 } else { 21_000 }, price);
        let fee_log = |amount| alloy_primitives::Log {
            address: Address::ZERO,
            data: tempo_contracts::precompiles::ITIP20::Transfer {
                from: Address::ZERO,
                to: tempo_contracts::precompiles::TIP_FEE_MANAGER_ADDRESS,
                amount,
            }
            .encode_log_data(),
        };
        let (real_logs, shadow_logs) = (
            vec![alloy_primitives::Log::empty(), fee_log(real_amount)],
            vec![fee_log(shadow_amount)],
        );
        let (real_actions, shadow_actions) = (post_fee(real_amount, 1), post_fee(shadow_amount, 0));
        let TxEvidence::Differs(arms) = &mut evidence.txs[0] else {
            unreachable!("fixture creates differing arms");
        };
        arms.real.receipt_log_count = real_logs.len();
        arms.shadow.receipt_log_count = shadow_logs.len();
        arms.real.fee_normalized = super::super::normalized_fee_transfer(&real_logs, &real_actions);
        arms.shadow.fee_normalized =
            super::super::normalized_fee_transfer(&shadow_logs, &shadow_actions);
        arms.real.actions = real_actions;
        arms.shadow.actions = shadow_actions;
        accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                name: "receipt_logs",
                address: None,
                slot: None,
                fee_associated: false,
            },
        )
    }

    #[test]
    fn transaction_result_expectation_accepts_shared_2d_nonce_log() {
        let tx = withdrawal_tx(U256::from(2), 7);
        let sender = tx.recover_signer().unwrap();
        let fee_price = tx.effective_gas_price(None);
        let (real_amount, shadow_amount) = (
            calc_gas_balance_spending(21_000, fee_price),
            calc_gas_balance_spending(21_200, fee_price),
        );
        let nonce_log = alloy_primitives::Log {
            address: NONCE_PRECOMPILE_ADDRESS,
            data: INonce::NonceIncremented {
                account: sender,
                nonceKey: U256::from(2),
                newNonce: 8,
            }
            .encode_log_data(),
        };
        let fee_log = |amount| alloy_primitives::Log {
            address: Address::ZERO,
            data: tempo_contracts::precompiles::ITIP20::Transfer {
                from: Address::ZERO,
                to: tempo_contracts::precompiles::TIP_FEE_MANAGER_ADDRESS,
                amount,
            }
            .encode_log_data(),
        };
        let real_logs = vec![
            nonce_log.clone(),
            alloy_primitives::Log::empty(),
            fee_log(real_amount),
        ];
        let shadow_logs = vec![nonce_log, fee_log(shadow_amount)];
        let (expectation, mut evidence, _) = transaction_result_fixture();
        let TxEvidence::Differs(arms) = &mut evidence.txs[0] else {
            unreachable!("fixture creates differing arms");
        };
        arms.real.receipt_log_count = real_logs.len();
        arms.shadow.receipt_log_count = shadow_logs.len();
        for observed in [&mut arms.real, &mut arms.shadow] {
            observed.nonce_increment = Some((sender, U256::from(2), 8));
            observed.nonce_increment_count = 1;
        }
        arms.real.actions = post_fee(real_amount, 2);
        arms.shadow.actions = post_fee(shadow_amount, 1);
        arms.real.fee_normalized =
            super::super::normalized_fee_transfer(&real_logs, &arms.real.actions);
        arms.shadow.fee_normalized =
            super::super::normalized_fee_transfer(&shadow_logs, &arms.shadow.actions);
        assert!(accepts_transaction_result_rule(
            &expectation,
            &evidence,
            Boundary::Transaction(0),
            &tx,
            &Field {
                name: "receipt_logs",
                address: None,
                slot: None,
                fee_associated: false,
            },
        ));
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
            check: Check::Fn(|_, field| (field.name == "output").then_some(())),
        };
        let second = Expectation {
            id: "test.second-output",
            check: Check::Fn(|_, field| (field.name == "output").then_some(())),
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
        assert_eq!(report.samples[0].1.field.name, "execution");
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
        assert_eq!(report.samples[0].1.field.name, "code");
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
        assert_eq!(report.samples[0].1.field.name, "storage_reset");
        assert_eq!(outcome, ReplayOutcome::Findings);
        assert_eq!(verdicts, [ReplayOutcome::Findings]);
    }
}

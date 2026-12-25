//! Reviewed baseline and fork-specific expectations for shadow replay.
//!
//! Checks receive one difference, not a transaction, and accept it or leave it unexplained. Fork
//! rules come from one JSON file per candidate hardfork, compiled into the binary.

use super::{
    Arms, Boundary, Evidence, ObservedTx, ReplayOutcome, TxEvidence,
    analysis::{Field, FieldKind},
    fees::{PostTxFee, fee_hook_slot_change, post_tx_fee},
};
use crate::types::{OUTCOME_STATUS_FAILED, OUTCOME_STATUS_SUCCESS};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, TxKind, keccak256};
use alloy_sol_types::SolCall as _;
use eyre::{OptionExt as _, WrapErr as _};
use serde::{
    Deserialize, Deserializer,
    de::{Error as _, value::BorrowedStrDeserializer},
};
use std::collections::{BTreeMap, HashSet};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::ZONE_PORTAL_IMPL_ADDRESS,
    zones::{
        LegacyZonePortal, T13_ZONE_PORTAL_RUNTIME, T14_ZONE_PORTAL_RUNTIME,
        T15_ZONE_PORTAL_RUNTIME, submitBatchCall,
    },
};
use tempo_precompiles::{
    storage::StorageAction, tip_fee_manager::amm::compute_amount_out,
    zone_factory::ZONE_PORTAL_PROXY_RUNTIME,
};
use tempo_primitives::{
    TempoAddressExt as _, TempoTxEnvelope, transaction::calc_gas_balance_spending,
};

const LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS: [u8; 4] =
    LegacyZonePortal::processWithdrawalsCall::SELECTOR;
const ZONE_PORTAL_SUBMIT_BATCH: [u8; 4] = submitBatchCall::SELECTOR;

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
            Check::SkipHeaderChecks | Check::IgnoreUncaptured(_) => return None,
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

    /// Whether `tx` may read state the corpus did not capture without being compared.
    pub(super) fn ignores_uncaptured(&self, tx: &TempoTxEnvelope) -> bool {
        let Check::IgnoreUncaptured(selector) = &self.check else {
            return false;
        };
        tx.calls().all(|(to, input)| {
            to.to().is_some_and(|to| to.zone_portal_id().is_some()) && input.starts_with(selector)
        })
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
    /// Zone portal calls with this selector whose uncaptured reads count as expected.
    IgnoreUncaptured([u8; 4]),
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
///
/// Assumes EVM revert rollback holds on the failed arm and the author reviewed matched historical
/// traffic: leaves `fee_associated` differences to `fee.post-tx-state` and accepts all other
/// non-execution differences on matched transactions without checking reverted-arm logs or state.
#[derive(Debug)]
pub(crate) struct TransactionResultExpectation {
    target: TransactionTarget,
    selector: Option<[u8; 4]>,
    expected: ExpectedOutcome,
}

impl TransactionResultExpectation {
    fn accepts(&self, ctx: &Context<'_>, field: &Field) -> Option<()> {
        if !matches!(ctx.boundary, Boundary::Transaction(_))
            || field.kind == FieldKind::Execution
            || field.fee_associated
        {
            return None;
        }
        let mut calls = ctx.tx?.calls();
        let (TxKind::Call(target), input) = calls.next()? else {
            return None;
        };
        if calls.next().is_some() || self.selector.is_some_and(|s| !input.starts_with(&s)) {
            return None;
        }
        let (real, shadow) = ctx.observed_txs()?;
        let (succeeded, failed) = self.expected.arms(real, shadow);
        (self.target.matches(target, real, shadow)
            && succeeded.outcome.0 == OUTCOME_STATUS_SUCCESS
            && failed.outcome.0 == OUTCOME_STATUS_FAILED
            && failed.outcome.1 == "Revert"
            && real.output_hash == KECCAK256_EMPTY
            && shadow.output_hash == KECCAK256_EMPTY)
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
        let route = |fee: &PostTxFee<'_>| {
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
        };
        // A different fee route cannot be inferred from a changed fee amount alone.
        if route(&real_fee)? != route(&shadow_fee)? {
            return None;
        }
        let (real_before, real_after) = fee_hook_slot_change(real_fee.actions, address, slot)?;
        let (shadow_before, shadow_after) =
            fee_hook_slot_change(shadow_fee.actions, address, slot)?;
        // Compare post-hook entry values so call effects are not attributed to fee differences.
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
            Rule::IgnoreUncaptured { id, fork, selector } => {
                (id, fork, Check::IgnoreUncaptured(selector))
            }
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
    IgnoreUncaptured {
        id: &'a str,
        fork: TempoHardfork,
        #[serde(deserialize_with = "selector")]
        selector: [u8; 4],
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
    ZONE_PORTAL_SUBMIT_BATCH,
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
    use alloy_primitives::{Bytes, Signature, U256};
    use evm2::evm::AccountInfo;
    use tempo_contracts::{
        precompiles::ZONE_VERIFIER_ADDRESS,
        zones::{T13_ZONE_VERIFIER_RUNTIME, ZONE_PORTAL_RUNTIME},
    };
    use tempo_precompiles::{storage::FeeHook, zone_factory::portal_address};
    use tempo_primitives::{TempoTransaction, transaction::Call};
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
            settlement,
            dkg_outcome,
        ] = [
            FEE_STATE.id,
            "t14.zone-portal-upgrade",
            "t14.proposer-fee-recipient-check",
            "t15.zone-runtime-upgrade",
            "t15.legacy-withdrawal-selector-revert",
            "t15.zone-settlement-uncaptured",
            "t15.boundary-dkg-outcome-check",
        ];
        assert_eq!(ids(T13, T14), [fee, t14, fee_recipient]);
        assert_eq!(ids(T14, T14), [fee]);
        assert_eq!(
            ids(T14, T15),
            [fee, t15, transaction_result, settlement, dkg_outcome]
        );
        assert_eq!(
            ids(T13, T15),
            [
                fee,
                t14,
                fee_recipient,
                t15,
                transaction_result,
                settlement,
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
    #[test_case(&[("a", "T14", &[PORTAL])], Some(("runtime-upgrade", "storage")) => "unknown variant `storage`, expected one of `runtime-upgrade`, `transaction-result`, `skip-header-checks`, `ignore-uncaptured` at line 1 column 45")]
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

    fn signed_tx(calls: Vec<Call>) -> TempoTxEnvelope {
        TempoTransaction {
            max_priority_fee_per_gas: 1_000_000_000_000,
            max_fee_per_gas: 1_000_000_000_000,
            gas_limit: 35_212,
            calls,
            ..Default::default()
        }
        .into_signed(Signature::test_signature().into())
        .into()
    }

    #[test]
    fn fee_state_accepts_verified_transfers_at_different_log_positions() {
        let mut ev = evidence(1);
        let a = differs(&mut ev, 0, [1_000, 1_200]);
        for (arm, gas, log, after) in [(&mut a.real, 1_000, 1, 900), (&mut a.shadow, 1_200, 0, 800)]
        {
            write_slot(arm, after);
            arm.actions = post_fee(U256::from(gas), log);
            arm.actions.insert(
                3,
                StorageAction::Sstore(
                    Address::ZERO,
                    U256::ZERO,
                    U256::from(1_000),
                    U256::from(after),
                ),
            );
            arm.fee_normalized = Some(B256::repeat_byte(1));
        }
        let field = Field {
            kind: FieldKind::Storage,
            address: Some(Address::ZERO),
            slot: Some(U256::ZERO),
            fee_associated: true,
        };
        let tx = signed_tx(vec![]);
        let ctx = Context {
            boundary: Boundary::Transaction(0),
            evidence: &ev,
            watched: &BTreeMap::new(),
            base_fee: None,
            tx: Some(&tx),
        };
        assert!(FEE_STATE.accepts(&ctx, &field).is_some());
    }

    #[test_case("UNKNOWN_TARGET", "LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS", "revert" => "unknown constant UNKNOWN_TARGET")]
    #[test_case("ZONE_PORTAL_PROXY_RUNTIME", "UNKNOWN_SELECTOR", "revert" => "unknown constant UNKNOWN_SELECTOR")]
    #[test_case("ZONE_PORTAL_PROXY_RUNTIME", "LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS", "halt" => "unknown variant `halt`, expected `revert` or `success`")]
    fn invalid_transaction_result_rule(target: &str, selector: &str, expected: &str) -> String {
        let json = format!(
            r#"[{{"id":"a","fork":"T15","kind":"transaction-result","target":"{target}","selector":"{selector}","expected":"{expected}"}}]"#
        );
        let err = format!("{:#}", parse(TempoHardfork::T15, json.leak()).unwrap_err());
        err.split(" at line ").next().unwrap().to_owned()
    }

    #[test]
    fn transaction_result_accepts_matching_calls_only() {
        let legacy = rule("t15.legacy-withdrawal-selector-revert");
        let proxy = Some(keccak256(ZONE_PORTAL_PROXY_RUNTIME));
        let make_ev = |real_ok, reason: &str, code: [Option<B256>; 2], out: [B256; 2]| {
            let mut ev = evidence(1);
            let a = differs(&mut ev, 0, [21_000, 21_200]);
            let ok = (OUTCOME_STATUS_SUCCESS, "Success".into());
            let fail = (OUTCOME_STATUS_FAILED, reason.into());
            (a.real.outcome, a.shadow.outcome) = if real_ok { (ok, fail) } else { (fail, ok) };
            (a.real.target_code_hash, a.shadow.target_code_hash) = (code[0], code[1]);
            (a.real.output_hash, a.shadow.output_hash) = (out[0], out[1]);
            ev
        };
        let check = |r: &Expectation, ev: &Evidence, tx: &TempoTxEnvelope, boundary, f: Field| {
            let ctx = Context {
                boundary,
                evidence: ev,
                watched: &BTreeMap::new(),
                base_fee: None,
                tx: Some(tx),
            };
            r.accepts(&ctx, &f).is_some()
        };
        let field = |kind, fee_associated| Field {
            kind,
            address: Some(portal_address(1)),
            slot: (kind == FieldKind::Storage).then_some(U256::ZERO),
            fee_associated,
        };
        let call = |to, data: &[u8]| Call::new(to, Bytes::copy_from_slice(data));
        let sel = &LEGACY_ZONE_PORTAL_PROCESS_WITHDRAWALS;
        let tx = signed_tx(vec![call(portal_address(1), sel)]);
        let ev = make_ev(true, "Revert", [proxy, proxy], [KECCAK256_EMPTY; 2]);
        let tx0 = Boundary::Transaction(0);
        let outcome = field(FieldKind::Outcome, false);

        for kind in [
            FieldKind::Outcome,
            FieldKind::Output,
            FieldKind::ReceiptLogs,
            FieldKind::Existence,
            FieldKind::Balance,
            FieldKind::Nonce,
            FieldKind::Code,
            FieldKind::StorageReset,
            FieldKind::Storage,
        ] {
            assert!(check(&legacy, &ev, &tx, tx0, field(kind, false)));
        }
        // Matches any deployed address carrying the target runtime bytecode on both arms.
        let other = signed_tx(vec![call(Address::repeat_byte(0x99), sel)]);
        assert!(check(&legacy, &ev, &other, tx0, outcome));

        // Rejects fee-associated fields, execution failures, and non-transaction boundaries.
        assert!(!check(
            &legacy,
            &ev,
            &tx,
            tx0,
            field(FieldKind::Storage, true)
        ));
        assert!(!check(
            &legacy,
            &ev,
            &tx,
            tx0,
            field(FieldKind::Execution, false)
        ));
        assert!(!check(
            &legacy,
            &ev,
            &tx,
            Boundary::PreBlock,
            field(FieldKind::Code, false)
        ));

        let wrong_sel = signed_tx(vec![call(portal_address(1), &[0xde, 0xad, 0xbe, 0xef])]);
        let batch = signed_tx(vec![
            call(portal_address(1), sel),
            call(portal_address(1), sel),
        ]);
        let wrong_code = Some(keccak256(T15_ZONE_PORTAL_RUNTIME));
        let non_empty = B256::repeat_byte(1);
        for (bad_ev, bad_tx) in [
            (&ev, &wrong_sel),
            (&ev, &batch),
            (
                &make_ev(true, "Revert", [None, proxy], [KECCAK256_EMPTY; 2]),
                &tx,
            ),
            (
                &make_ev(true, "Revert", [proxy, None], [KECCAK256_EMPTY; 2]),
                &tx,
            ),
            (
                &make_ev(true, "Revert", [proxy, wrong_code], [KECCAK256_EMPTY; 2]),
                &tx,
            ),
            (
                &make_ev(true, "OutOfGas", [proxy, proxy], [KECCAK256_EMPTY; 2]),
                &tx,
            ),
            (
                &make_ev(true, "Revert", [proxy, proxy], [non_empty, KECCAK256_EMPTY]),
                &tx,
            ),
            (
                &make_ev(true, "Revert", [proxy, proxy], [KECCAK256_EMPTY, non_empty]),
                &tx,
            ),
            (
                &make_ev(false, "Revert", [proxy, proxy], [KECCAK256_EMPTY; 2]),
                &tx,
            ),
        ] {
            assert!(!check(&legacy, bad_ev, bad_tx, tx0, outcome));
        }

        // Address target with omitted selector and expected=success.
        let json = r#"[{"id":"a","fork":"T15","kind":"transaction-result","target":"ZONE_PORTAL_IMPL_ADDRESS","expected":"success"}]"#;
        let addr_rule = &parse(TempoHardfork::T15, json).unwrap().0[0].1;
        let success_ev = make_ev(false, "Revert", [None, None], [KECCAK256_EMPTY; 2]);
        let impl_tx = signed_tx(vec![call(ZONE_PORTAL_IMPL_ADDRESS, &[0x12, 0x34])]);
        assert!(check(addr_rule, &success_ev, &impl_tx, tx0, outcome));
        assert!(!check(addr_rule, &success_ev, &tx, tx0, outcome));
        assert!(!check(addr_rule, &ev, &impl_tx, tx0, outcome));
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

        fn shadow(evidence: &mut Evidence) -> &mut ObservedTx {
            match &mut evidence.txs[0] {
                TxEvidence::Differs(arms) => &mut arms.shadow,
                _ => unreachable!("set above"),
            }
        }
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

    #[test]
    fn ignores_uncaptured_reads_of_settlement_calls_only() {
        let ignore = rule("t15.zone-settlement-uncaptured");
        let outcome = |to, selector: [u8; 4], error| {
            let mut evidence = evidence(1);
            evidence.txs[0] = TxEvidence::Failed(error);
            evidence.touched.insert(0, [to].into());
            let tx = signed_tx(vec![Call::new(to, Bytes::copy_from_slice(&selector))]);
            let mut block = Block::default();
            block.body.transactions.push(tx);
            let block = RecoveredBlock::new_unhashed(block, vec![Address::ZERO]);
            let (report, outcome, verdicts) = watch(&evidence, &[&ignore], &block, [to]);
            assert_eq!(report.outcome(&evidence), outcome);
            assert_eq!(verdicts, [outcome]);
            outcome
        };
        let (portal, submit) = (portal_address(1), ZONE_PORTAL_SUBMIT_BATCH);
        assert_eq!(
            outcome(portal, submit, missing_account()),
            ReplayOutcome::Expected
        );
        for (to, selector) in [(portal, [0; 4]), (Address::ZERO, submit)] {
            assert_eq!(
                outcome(to, selector, missing_account()),
                ReplayOutcome::Inconclusive
            );
        }
        assert_eq!(
            outcome(portal, submit, eyre::eyre!("rejected")),
            ReplayOutcome::Findings
        );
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

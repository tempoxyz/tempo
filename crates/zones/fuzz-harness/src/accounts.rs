//! The zone's configurable account checks (TIP-1154): what the zone shows of the watched accounts
//! beside what Tempo holds for them at the zone's anchor, after every step.

use std::{
    collections::{BTreeMap, HashSet},
    fmt, iter,
    sync::Arc,
};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Signature, TxKind, U256};
use alloy_sol_types::SolCall as _;
use evm2::{
    EvmFeatures,
    evm::{AccountInfo, SystemTx},
};
use invariants_core::{Call, Observe as _, ObserveError, Outcome, Report, Views};
use reth_evm::ConfigureEvm as _;
use reth_primitives_traits::Recovered;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, IAccountKeychain::getKeyCall,
    PATH_USD_ADDRESS,
};
use tempo_evm::TempoEvm;
use tempo_fuzz_engine::{StepState, invariant_infos, observed};
use tempo_fuzz_types::InvariantInfo;
use tempo_invariants::{
    Checked as _, StepChecked as _, Tx,
    configurable_account::Leaf,
    zone_account::{
        self, Mirror, Tempo, VIEW, VIEW_DOC, Zone as ZoneModel, ZoneAt, ZoneLeaf, ZoneLeaves,
        ZoneStep,
    },
};
use tempo_primitives::{
    TempoTxEnvelope,
    transaction::{TempoSignature, TempoTransaction},
};
use zone_evm::{L1OverlayDB, ZoneEvmConfig};
use zone_precompiles::L1StorageReader as _;
use zone_primitives::constants::{
    TEMPO_STATE_ADDRESS, ZONE_FEE_MANAGER_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
};

use crate::engine::L1;

/// The most accounts the checks watch, as each costs views at every step.
const MAX_WATCHED: usize = 32;

/// The gas each zone view's simulated transaction may use.
const VIEW_GAS_LIMIT: u64 = 10_000_000;

/// The zone account checks and their counter of reads that failed, for the harness's catalog.
pub(crate) fn catalog() -> Vec<InvariantInfo> {
    invariant_infos(zone_account::CHECKS)
        .chain(invariant_infos(zone_account::STEP_CHECKS))
        .chain(invariant_infos(zone_account::LEAF_CHECKS))
        .chain(iter::once(InvariantInfo {
            id: VIEW.to_string(),
            doc: VIEW_DOC.to_string(),
            tip: Some("TIP-1154".to_string()),
            covers: Vec::new(),
            since: None,
            until: None,
        }))
        .collect()
}

/// What the zone account checks carry between a run's steps, as [`crate::Zone`]'s engine checks.
#[derive(Debug, Default)]
pub struct Last {
    /// What the zone showed after the last step, unless it could not be read.
    mirror: Option<Mirror>,
    /// Whether a step ran before.
    stepped: bool,
}

/// Which side of a step a read sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Before,
    After,
}

/// The zone's configurable account checks over the accounts they watch.
#[derive(Debug, Clone)]
pub(crate) struct AccountChecks {
    /// The accounts the checks read: the zone's system contracts first.
    watched: Vec<Address>,
}

impl AccountChecks {
    /// Checks watching the zone's system contracts, then the accounts L1 holds a commitment for,
    /// `committed`, the ones TIP-1154 treats differently, those that send first, then the other
    /// `senders`, then `watched`, up to [`MAX_WATCHED`] in all.
    pub(crate) fn new(
        committed: impl IntoIterator<Item = Address>,
        senders: impl IntoIterator<Item = Address>,
        watched: impl IntoIterator<Item = Address>,
    ) -> Self {
        let senders: Vec<Address> = senders.into_iter().collect();
        let (signing, unsigning): (Vec<Address>, Vec<Address>) = committed
            .into_iter()
            .partition(|account| senders.contains(account));
        let mut accounts = vec![
            TEMPO_STATE_ADDRESS,
            ZONE_INBOX_ADDRESS,
            ZONE_OUTBOX_ADDRESS,
            ZONE_FEE_MANAGER_ADDRESS,
        ];
        accounts.extend(signing);
        accounts.extend(unsigning);
        accounts.extend(senders);
        accounts.extend(watched);
        let mut seen = HashSet::new();
        accounts.retain(|account| seen.insert(*account));
        accounts.truncate(MAX_WATCHED);
        Self { watched: accounts }
    }

    /// Checks what the zone shows after the step `state` ends against what it showed before it:
    /// after the run's last step, `last`, which it then replaces, or, for the run's first step and
    /// one after a step whose zone could not be read, as read before the step.
    pub(crate) fn check(
        &self,
        last: &mut Last,
        state: &StepState<'_, ZoneEvmConfig<L1>>,
        report: &mut Report,
    ) {
        let fork = Some(&state.env().spec);
        // A pre-state can break only what the zone stores: how it reads and serves Tempo is the
        // zone's own, and a zone that gets it wrong would on any pre-state.
        if state.start() {
            if state.env().spec.is_t14() {
                let accounts: Vec<Address> = state.changed().collect();
                let leaves = self.leaves(state, &accounts, None, report);
                report.run(ZoneLeaves::CHECKS, &leaves, fork);
            }
            return;
        }
        let stepped = std::mem::replace(&mut last.stepped, true);
        let pre = last.mirror.take();
        let Some(zone) = self.zone(state, Side::After, report) else {
            return;
        };
        let anchor = zone.anchor();
        // Tempo's state at an anchor never changes, so neither do its commitments there.
        let tempo = match pre.as_ref().and_then(|pre| pre.tempo_side()) {
            Some(tempo)
                if pre
                    .as_ref()
                    .is_some_and(|pre| pre.zone().anchor() == anchor) =>
            {
                tempo.clone()
            }
            _ => Tempo::new(self.commitments(state, anchor.number, report)),
        };
        let post = Mirror::new(zone, Some(tempo));
        report.run(Mirror::CHECKS, &post, fork);

        let ran = &state.effects().ran;
        // The sequencer's own transactions act for no account.
        let tx = ran.tx().filter(|tx| !tx.system);
        // The watched accounts Tempo commits to are served the marker whether or not the step
        // touched them.
        let committed = self.watched.iter().copied().filter(|account| {
            post.tempo_side()
                .and_then(|tempo| tempo.of(*account))
                .is_some_and(|commitment| !commitment.is_zero())
        });
        let mut accounts: Vec<Address> = state
            .changed()
            .chain(committed)
            .chain(
                tx.iter()
                    .flat_map(|tx| iter::once(tx.sender).chain(tx.authority.accounts())),
            )
            .collect();
        accounts.sort_unstable();
        accounts.dedup();
        let leaves = self.leaves(state, &accounts, Some(&post), report);
        report.run(ZoneLeaves::CHECKS, &leaves, fork);
        // Without the last step's mirror, the zone is read before this step. A read that fails
        // there on the run's first step breaks [`VIEW`]; on a later one the last step's own read
        // already did.
        let pre = match pre {
            Some(pre) => Some(pre),
            None => {
                let mut unjudged = Report::default();
                let report = if stepped { &mut unjudged } else { &mut *report };
                self.zone(state, Side::Before, report).map(|zone| {
                    let tempo = match post.tempo_side() {
                        Some(tempo) if post.zone().anchor() == zone.anchor() => tempo.clone(),
                        _ => Tempo::new(self.commitments(state, zone.anchor().number, report)),
                    };
                    Mirror::new(zone, Some(tempo))
                })
            }
        };
        // A block's pre- and post-execution changes are judged too: nothing but a system
        // transaction may move the anchor, and no step may change what the zone reads at one.
        last.mirror = Some(match pre {
            Some(mut pre) => {
                if let Some(tx) = tx
                    && pre.zone().anchor() == post.zone().anchor()
                {
                    self.read_access_keys(&mut pre, state, tx, report);
                }
                let step = ZoneStep::new(pre, post, Arc::clone(state.effects()));
                report.run(Mirror::STEP_CHECKS, &step, fork);
                step.post
            }
            // The step's checks applied but judged nothing.
            None => {
                for check in Mirror::STEP_CHECKS {
                    if check.meta.applies(&state.env().spec) {
                        report.counts.entry(check.id).or_default().evaluated += 1;
                    }
                }
                post
            }
        });
    }

    /// Reads each non-inline access key's stored keychain grant before `tx`, its Tempo commitment
    /// at `pre`'s anchor, and whether it was ineligible on the zone before `tx`.
    fn read_access_keys(
        &self,
        pre: &mut Mirror,
        state: &StepState<'_, ZoneEvmConfig<L1>>,
        tx: &Tx,
        report: &mut Report,
    ) {
        let inline = tx.authority.grant.map(|g| g.key_id);
        let mut keys: Vec<Address> = tx
            .authority
            .access_keys()
            .map(|(key, _)| key)
            .filter(|&key| inline != Some(key))
            .collect();
        if keys.is_empty() {
            return;
        }
        keys.sort_unstable();
        keys.dedup();
        let Some(db_before) = state.database_before() else {
            return;
        };
        let mut evm = state
            .evm_config()
            .evm_with_env(db_before, state.env().clone());
        let l1 = state.evm_config().l1_reader();
        let anchor = pre.zone().anchor().number;
        let spec = state.env().spec;
        for key in keys {
            let input: Bytes = getKeyCall {
                account: tx.sender,
                keyId: key,
            }
            .abi_encode()
            .into();
            let cache = &mut evm.overlay_db_mut().cache;
            cache.accounts.clear();
            cache.storage.clear();
            state.forget_missed();
            let result = evm
                .system_call(SystemTx::new(ACCOUNT_KEYCHAIN_ADDRESS, input).with_caller(tx.sender));
            if state.missed() {
                continue;
            }
            let output = match result {
                Ok(executed) if executed.result().is_success() => executed.result().output.clone(),
                Ok(executed) => {
                    observed::<(), _>(
                        report,
                        VIEW,
                        key,
                        Err(ObserveError::Views(format!(
                            "{} failed: {}",
                            getKeyCall::SIGNATURE,
                            executed.result().output
                        ))),
                    );
                    continue;
                }
                Err(err) => {
                    observed::<(), _>(
                        report,
                        VIEW,
                        key,
                        Err(ObserveError::Views(format!(
                            "{} failed: {err}",
                            getKeyCall::SIGNATURE
                        ))),
                    );
                    continue;
                }
            };
            let Some(info) = observed(
                report,
                VIEW,
                key,
                getKeyCall::abi_decode_returns(&output).map_err(|err| {
                    ObserveError::Views(format!("{} decode failed: {err}", getKeyCall::SIGNATURE))
                }),
            ) else {
                continue;
            };
            let Some(account) = state.account_before(key) else {
                continue;
            };
            let coded = account
                .as_ref()
                .is_some_and(|info| info.code_hash != KECCAK256_EMPTY);
            let is_reserved = reserved(key, spec);
            let tempo = pre
                .tempo_side()
                .and_then(|tempo| tempo.of(key))
                .or_else(|| {
                    observed(
                        report,
                        VIEW,
                        key,
                        l1.read_l1_commitment(key, anchor)
                            .map_err(ObserveError::Views),
                    )
                });
            pre.add_access_key(tx.sender, key, info, tempo, is_reserved, coded);
        }
    }

    /// Tempo's commitment of each watched account at `anchor`, as the zone's L1 reader answers;
    /// one whose read fails breaks [`VIEW`] in `report` and is left out.
    fn commitments(
        &self,
        state: &StepState<'_, ZoneEvmConfig<L1>>,
        anchor: u64,
        report: &mut Report,
    ) -> BTreeMap<Address, B256> {
        let l1 = state.evm_config().l1_reader();
        self.watched
            .iter()
            .filter_map(|&address| {
                let read = l1.read_l1_commitment(address, anchor);
                let read = observed(report, VIEW, address, read.map_err(ObserveError::Views))?;
                Some((address, read))
            })
            .collect()
    }

    /// What the zone shows of the watched accounts on `side` of the step, from T14, when TIP-1154
    /// activates.
    fn zone(
        &self,
        state: &StepState<'_, ZoneEvmConfig<L1>>,
        side: Side,
        report: &mut Report,
    ) -> Option<ZoneModel> {
        if !state.env().spec.is_t14() {
            return None;
        }
        let mut views = ZoneViews::new(state, side)?;
        let coded: Vec<Address> = self
            .watched
            .iter()
            .copied()
            .filter(|address| {
                matches!(
                    views.account(*address),
                    Some(Some(info)) if info.code_hash != KECCAK256_EMPTY
                )
            })
            .collect();
        let spec = state.env().spec;
        let reserved: Vec<Address> = self
            .watched
            .iter()
            .copied()
            .filter(|address| reserved(*address, spec))
            .collect();
        let at = ZoneAt {
            tempo_state: TEMPO_STATE_ADDRESS,
            inbox: ZONE_INBOX_ADDRESS,
            precompile: CONFIGURABLE_ACCOUNT_ADDRESS,
            accounts: &self.watched,
            coded: &coded,
            reserved: &reserved,
        };
        observed(report, VIEW, "the zone", ZoneModel::observe(&mut views, at))
    }

    /// The TIP-1108 leaves of `accounts`: what the zone stores, what it serves through Tempo's
    /// overlay at `mirror`'s anchor, and what Tempo commits to there, read again only for an
    /// account `mirror` did not read. A read that fails breaks [`VIEW`] in `report`; one that
    /// needs a key an exact pre-state lacks is left unread. Without `mirror` only what the zone
    /// stores is read.
    fn leaves(
        &self,
        state: &StepState<'_, ZoneEvmConfig<L1>>,
        accounts: &[Address],
        mirror: Option<&Mirror>,
        report: &mut Report,
    ) -> ZoneLeaves {
        let anchor = mirror.map(|mirror| mirror.zone().anchor().number);
        let known = |address| mirror?.tempo_side()?.of(address);
        use evm2::evm::DynDatabase as _;
        let spec = state.env().spec;
        let l1 = state.evm_config().l1_reader();
        let mut overlay = L1OverlayDB::new(
            evm2::evm::Db::new(state.database()),
            l1.clone(),
            state.evm_config().portal_address(),
            spec,
        );
        if let Some(anchor) = anchor {
            overlay.l1_state().begin_transaction(U256::from(anchor));
        }
        let mut of = BTreeMap::new();
        for &address in accounts {
            let Some(account) = state.account(address) else {
                continue;
            };
            let extension = account
                .as_ref()
                .is_some_and(|info| !info.extension.is_empty());
            // An extension that does not encode leaves no commitment, which `extension` catches.
            let stored = state.leaf(address).unwrap_or_else(|| Leaf {
                commitment: B256::ZERO,
                code_hash: account
                    .as_ref()
                    .map_or(KECCAK256_EMPTY, |info| info.code_hash),
            });
            let (served, tempo) = match anchor {
                None => (None, None),
                Some(anchor) => {
                    state.forget_missed();
                    let served = overlay.get_account(&address);
                    let served = if state.missed() {
                        None
                    } else {
                        let read = served.map_err(|err| ObserveError::Views(err.to_string()));
                        observed(report, VIEW, address, read)
                            .map(|info| info.map_or(KECCAK256_EMPTY, |info| info.code_hash))
                    };
                    // An unread commitment leaves the checks on Tempo's side unarmed.
                    let tempo = known(address).or_else(|| {
                        let read = l1.read_l1_commitment(address, anchor);
                        observed(report, VIEW, address, read.map_err(ObserveError::Views))
                    });
                    (served, tempo)
                }
            };
            of.insert(
                address,
                ZoneLeaf {
                    stored,
                    extension,
                    reserved: reserved(address, spec),
                    served,
                    tempo,
                },
            );
        }
        ZoneLeaves { of }
    }
}

/// Whether the zone never reads Tempo for `address` at `spec`: an address no native account
/// may hold, or one of the zone's precompiles.
fn reserved(address: Address, spec: TempoHardfork) -> bool {
    !tempo_chainspec::is_valid_native_account(address, spec)
        || zone_precompiles::is_zone_precompile(address, spec)
}

/// Read-only calls against zone state, each run as a simulated zone transaction from the zero
/// address without fees: Tempo's overlay applies only inside a zone transaction.
///
/// A call that reads a key an exact pre-state lacks is unanswered, as the engine's own views treat
/// it: the pre-state holds only what execution touched.
struct ZoneViews<'a, 's> {
    state: &'a StepState<'s, ZoneEvmConfig<L1>>,
    side: Side,
    evm: TempoEvm<'a>,
    chain_id: u64,
}

impl<'a, 's> ZoneViews<'a, 's> {
    /// Views of the state on `side` of `state`'s step, in its zone block environment; `None`
    /// before a pre-state checked on its own.
    fn new(state: &'a StepState<'s, ZoneEvmConfig<L1>>, side: Side) -> Option<Self> {
        let mut env = state.env().clone();
        // A view pays no fee, so neither the sender's balance nor the block's base fee applies.
        for feature in [
            EvmFeatures::FEE_CHARGE,
            EvmFeatures::BALANCE_CHECK,
            EvmFeatures::BALANCE_TOP_UP,
            EvmFeatures::NONCE_CHECK,
            EvmFeatures::BLOCK_GAS_LIMIT_CHECK,
            EvmFeatures::BASE_FEE_CHECK,
            // Views default to the zero address as sender, which a pre-state may give code.
            EvmFeatures::EIP3607,
        ] {
            env.version.features.remove(feature);
        }
        let chain_id = env.version.chain_id;
        let evm = match side {
            Side::After => state.evm_config().evm_with_env(state.database(), env),
            Side::Before => state
                .evm_config()
                .evm_with_env(state.database_before()?, env),
        };
        Some(Self {
            state,
            side,
            evm,
            chain_id,
        })
    }

    /// The account at `address` on the views' side of the step, `None` if the pre-state cannot
    /// say.
    fn account(&self, address: Address) -> Option<Option<AccountInfo>> {
        match self.side {
            Side::After => self.state.account(address),
            Side::Before => self.state.account_before(address),
        }
    }
}

impl Views for ZoneViews<'_, '_> {
    type Error = ViewFailed;

    fn call(&mut self, calls: &[Call]) -> Result<Vec<Option<Outcome>>, ViewFailed> {
        calls
            .iter()
            .map(|call| {
                let tx = TempoTransaction {
                    chain_id: self.chain_id,
                    fee_token: Some(PATH_USD_ADDRESS),
                    gas_limit: VIEW_GAS_LIMIT,
                    calls: vec![tempo_primitives::transaction::Call {
                        to: TxKind::Call(call.to),
                        value: U256::ZERO,
                        input: call.input.clone(),
                    }],
                    ..Default::default()
                };
                let signature = TempoSignature::from(Signature::test_signature());
                let envelope = TempoTxEnvelope::AA(tx.into_signed(signature));
                let sender = call.from.unwrap_or(Address::ZERO);
                let tx = Recovered::new_unchecked(envelope, sender);
                // An exact pre-state that lacks the zero address would leave every view from it
                // unanswered, yet only fees and nonces read the sender, and views charge neither:
                // the sender is taken as empty.
                let absent = call.from.is_none() && self.account(sender).is_none();
                // The EVM caches what it loads, so a call reaches the database for every key it
                // reads only on an empty cache.
                let cache = &mut self.evm.overlay_db_mut().cache;
                cache.accounts.clear();
                cache.storage.clear();
                if absent {
                    cache.accounts.insert(sender, None);
                }
                self.state.forget_missed();
                let result = self
                    .evm
                    .call_tx(&Recovered::new_unchecked(tx.into(), sender));
                if self.state.missed() {
                    return Ok(None);
                }
                match result {
                    Err(err) => Err(ViewFailed {
                        selector: call
                            .input
                            .get(..4)
                            .map(Bytes::copy_from_slice)
                            .unwrap_or_default(),
                        target: call.to,
                        reason: err.to_string(),
                    }),
                    Ok(result) if result.status => Ok(Some(Outcome::Return(result.output))),
                    Ok(result) => Ok(Some(Outcome::Revert(result.output))),
                }
            })
            .collect()
    }

    fn partial(&self) -> bool {
        self.state.partial()
    }
}

/// A zone view call the EVM could not run.
#[derive(Debug)]
struct ViewFailed {
    selector: Bytes,
    target: Address,
    reason: String,
}

impl fmt::Display for ViewFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}: {}", self.selector, self.target, self.reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_l1_commits_to_are_watched_ahead_of_the_inputs() {
        let committed = Address::repeat_byte(0xc0);
        let many = (1..=2 * MAX_WATCHED as u8).map(Address::repeat_byte);
        let checks = AccountChecks::new([committed], [], many);
        assert_eq!(checks.watched.len(), MAX_WATCHED);
        assert_eq!(checks.watched[4], committed);
    }

    #[test]
    fn senders_are_watched_ahead_of_other_named_accounts() {
        let (idle, signing) = (Address::repeat_byte(0xc0), Address::repeat_byte(0xc1));
        let sender = Address::repeat_byte(0x5e);
        let many = (1..=2 * MAX_WATCHED as u8).map(Address::repeat_byte);
        let checks = AccountChecks::new([idle, signing], [sender, signing], many);
        assert_eq!(checks.watched.len(), MAX_WATCHED);
        assert_eq!(checks.watched[4..7], [signing, idle, sender]);
    }
}

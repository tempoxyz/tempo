//! The zone [`Engine`]: a zone's chain spec, EVM and consensus, its genesis, and the system
//! transactions its sequencer opens and closes every block with.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    sync::{Arc, LazyLock},
};

use alloy_consensus::{
    Header, Sealable as _, SignableTransaction as _, TxLegacy, transaction::Recovered,
};
use alloy_genesis::Genesis;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use evm2::evm::{Db, DynDatabase, SystemTx};
use invariants_core::Report;
use reth_evm::{BlockExecutionError, BlockValidationError, Database};
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork};
use tempo_contracts::{
    precompiles::{IAccountKeychain, INonce, IStorageCredits, ITIP20},
    zones::{IZoneOutbox, tempo_state::TempoState},
};
use tempo_evm::TempoEvm;
use tempo_fuzz_engine::{
    Anchor, Area, Chain, Engine, GenesisState, Rejection, StepState, chain_spec_on,
};
use tempo_fuzz_types::{ChainSpecInput, ErrorClass, HarnessInputKind, InvariantInfo};

use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, STORAGE_CREDITS_ADDRESS,
    storage::account_config_commitment, tip20::is_tip20_prefix,
};
use tempo_primitives::{
    TempoHeader, TempoTxEnvelope,
    transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
};
use zone_chainspec::ZoneChainSpec;
use zone_evm::{
    L1OverlayDB, ZoneConsensus, ZoneDbError, ZoneEvmConfig, build_advance_tempo_tx_from_parts,
};
use zone_precompiles::{
    L1StateError, L1StorageReader,
    ecies::AUTHENTICATED_WITHDRAWAL_ENCRYPTED_SIZE,
    tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_HASH},
};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, ZONE_OUTBOX_ADDRESS, decode_zone_chain_id};

use crate::{
    accounts::{self, AccountChecks, Last},
    protocol,
    types::{L1RecordedInput, L1StateInput},
};

/// The zone genesis the node ships, which every zone input's chain starts from.
const GENESIS_JSON: &str = include_str!("../../node/assets/zone-dev-genesis.json");

pub(crate) static GENESIS: LazyLock<Genesis> =
    LazyLock::new(|| serde_json::from_str(GENESIS_JSON).expect("the zone genesis parses"));

/// The zone genesis allocation, seeded once per process, as the Tempo harness seeds its own.
static GENESIS_STATE: LazyLock<GenesisState> = LazyLock::new(|| GenesisState::new(&GENESIS));

/// The zone genesis's chain spec.
static GENESIS_SPEC: LazyLock<TempoChainSpec> =
    LazyLock::new(|| TempoChainSpec::from_genesis(GENESIS.clone()));

/// A zone reading `l1`, executed as its node executes it.
#[derive(Debug, Clone)]
pub struct Zone {
    l1: L1,
    /// The zone genesis, anchored to the Tempo genesis on a Tempo chain.
    genesis: Cow<'static, GenesisState>,
    /// The TIP-1154 account checks, over the zone's system contracts, `watched` and the accounts
    /// `l1` commits to.
    accounts: AccountChecks,
}

impl Zone {
    /// A zone that reads `l1`, its account checks watching `senders`, then `watched`.
    pub fn new(
        l1: L1,
        senders: impl IntoIterator<Item = Address>,
        watched: impl IntoIterator<Item = Address>,
    ) -> Self {
        let genesis = match &l1 {
            L1::State(_) | L1::Recorded(_) => Cow::Borrowed(&*GENESIS_STATE),
            // The zone starts anchored to the Tempo genesis.
            L1::Chain(chain) => {
                let mut genesis = GENESIS_STATE.clone();
                let hash = chain.anchors[0].header().hash_slow();
                genesis.set_storage(
                    TEMPO_STATE_ADDRESS,
                    [
                        (TEMPO_BLOCK_HASH, hash.into()),
                        (TEMPO_BLOCK_NUMBER_SLOT, U256::ZERO),
                    ],
                );
                Cow::Owned(genesis)
            }
        };
        let accounts = AccountChecks::new(l1.committed(), senders, watched);
        Self {
            l1,
            genesis,
            accounts,
        }
    }
}

impl Engine for Zone {
    type ChainSpec = ZoneChainSpec;
    type EvmConfig = ZoneEvmConfig<L1>;
    type Consensus = ZoneConsensus;
    /// What the zone showed after the run's last step, which the account checks judge the next
    /// against.
    type Checks = Last;

    const IMPLEMENTATION: &'static str = "tempo-zone";
    const HARDFORKS: &'static [TempoHardfork] = TempoHardfork::VARIANTS
        .split_at(TempoHardfork::T13 as usize)
        .1;
    const INPUTS: &'static [HarnessInputKind] =
        &[HarnessInputKind::State, HarnessInputKind::Blockchain];

    fn chain(&self, input: &ChainSpecInput) -> Result<Chain<Self>, Rejection> {
        let (_, zone_id) = decode_zone_chain_id(input.chain_id)
            .map_err(|err| Rejection::new(ErrorClass::InvalidInput, err))?;
        let mut spec = chain_spec_on(GENESIS_SPEC.clone(), input)?;
        spec.inner.genesis.config.chain_id = input.chain_id;
        let spec = Arc::new(ZoneChainSpec {
            inner: Arc::new(spec),
        });
        let portal = tempo_precompiles::zone_factory::portal_address(zone_id);
        Ok(Chain {
            spec: Arc::clone(&spec),
            evm_config: ZoneEvmConfig::new(Arc::clone(&spec), self.l1.clone(), portal),
            consensus: ZoneConsensus::new(spec),
        })
    }

    /// A zone runs no fee AMM, stablecoin DEX, local TIP-403 registry (its TIP-403 storage is
    /// mirrored read-only from Tempo L1), validator config, or L1 address registry, and mirrors
    /// Tempo's configurable account commitments rather than keeping its own, so the TIP-1154
    /// checks in [`Self::check_step`] replace the TIP-1107 commitment ones; its signature checks,
    /// in [`Area::AccountSignatures`], still run.
    fn runs(area: Area) -> bool {
        !matches!(
            area,
            Area::FeeAmm
                | Area::Dex
                | Area::Tip403
                | Area::ValidatorConfig
                | Area::VirtualAddresses
                | Area::ConfigurableAccount
        )
    }

    fn genesis(&self) -> &GenesisState {
        &self.genesis
    }

    fn check_step(
        &self,
        last: &mut Last,
        state: &StepState<'_, Self::EvmConfig>,
        report: &mut Report,
    ) {
        self.accounts.check(last, state, report);
        protocol::check(state, report);
    }

    /// The sequencer leaves out the transactions the zone rejects.
    fn skips_invalid_txs(&self) -> bool {
        true
    }

    fn own_invariants() -> Vec<InvariantInfo> {
        accounts::catalog()
            .into_iter()
            .chain(protocol::catalog())
            .collect()
    }

    /// First argument of an account-scoped getter, which every one takes as the account it reads.
    /// These are the getters zone-precompiles' read rules (`check_caller`) restrict to.
    fn view_caller(&self, target: Address, input: &[u8]) -> Address {
        let scoped: &[[u8; 4]] = match target {
            _ if is_tip20_prefix(target) => &[
                ITIP20::balanceOfCall::SELECTOR,
                ITIP20::allowanceCall::SELECTOR,
                ITIP20::noncesCall::SELECTOR,
            ],
            NONCE_PRECOMPILE_ADDRESS => &[INonce::getNonceCall::SELECTOR],
            ACCOUNT_KEYCHAIN_ADDRESS => &[
                IAccountKeychain::getKeyCall::SELECTOR,
                IAccountKeychain::getRemainingLimitCall::SELECTOR,
                IAccountKeychain::getRemainingLimitWithPeriodCall::SELECTOR,
                IAccountKeychain::getAllowedCallsCall::SELECTOR,
                IAccountKeychain::isKeyAuthorizationWitnessBurnedCall::SELECTOR,
                IAccountKeychain::isAdminKeyCall::SELECTOR,
            ],
            STORAGE_CREDITS_ADDRESS => &[
                IStorageCredits::balanceOfCall::SELECTOR,
                IStorageCredits::modeOfCall::SELECTOR,
                IStorageCredits::budgetOfCall::SELECTOR,
            ],
            _ => return Address::ZERO,
        };
        match input.split_first_chunk::<4>() {
            Some((selector, args)) if scoped.contains(selector) => {
                args.first_chunk::<32>().map_or(Address::ZERO, |account| {
                    Address::from_word(B256::from(*account))
                })
            }
            _ => Address::ZERO,
        }
    }

    /// Reads storage through `L1OverlayDB`, anchoring it lazily on `MissingAnchor` so L1-mirrored
    /// slots resolve outside a zone transaction without duplicating mirroring rules.
    fn sload(
        &self,
        db: impl Database,
        spec: TempoHardfork,
        address: Address,
        slot: U256,
    ) -> Option<U256> {
        let mut overlay = L1OverlayDB::new(Db::new(db), self.l1.clone(), Address::ZERO, spec);
        match overlay.get_storage(&address, &slot) {
            Ok(word) => Some(word),
            Err(err)
                if matches!(
                    err.downcast_ref::<ZoneDbError>(),
                    Some(ZoneDbError::MissingAnchor)
                ) =>
            {
                let anchor = overlay
                    .inner_mut()
                    .get_storage(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT)
                    .ok()?;
                overlay.l1_state().begin_transaction(anchor);
                overlay.get_storage(&address, &slot).ok()
            }
            Err(_) => None,
        }
    }

    /// `advanceTempo` to the direct child of the Tempo block the zone last imported, at the zone
    /// block's timestamp, with no deposits, decryptions or newly enabled tokens.
    fn open_block(
        &self,
        evm: &mut TempoEvm<'_>,
        header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        let parent_hash = view(evm, TEMPO_STATE_ADDRESS, TempoState::tempoBlockHashCall {})?;
        let number = view(
            evm,
            TEMPO_STATE_ADDRESS,
            TempoState::tempoBlockNumberCall {},
        )?
        .checked_add(1)
        .ok_or_else(|| BlockValidationError::msg("the next Tempo block number overflows"))?;
        let tempo = match &self.l1 {
            L1::State(_) | L1::Recorded(_) => TempoHeader {
                inner: Header {
                    number,
                    parent_hash,
                    timestamp: header.inner.timestamp,
                    ..Default::default()
                },
                timestamp_millis_part: header.timestamp_millis_part,
                ..Default::default()
            },
            L1::Chain(chain) => chain
                .anchor(number)
                .ok_or_else(|| BlockValidationError::msg("no Tempo block to advance to"))?
                .header()
                .clone(),
        };
        Ok(vec![build_advance_tempo_tx_from_parts(
            &tempo,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            evm.version().chain_id,
        )])
    }

    /// `finalizeWithdrawalBatch` over the withdrawals the block left pending, as the sequencer
    /// closes a block that requested any. A block that requested none needs no batch.
    fn close_block(
        &self,
        evm: &mut TempoEvm<'_>,
        header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        let pending = view(
            evm,
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::getPendingWithdrawalsCall {},
        )?;
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        // The sequencer encrypts each sender to its withdrawal's `revealTo` key. Zone execution
        // checks only the ciphertext's length, so zeros of that length stand in for it.
        let encrypted_senders = pending
            .iter()
            .map(|withdrawal| match withdrawal.revealTo.is_empty() {
                true => Bytes::new(),
                false => Bytes::from(vec![0; AUTHENTICATED_WITHDRAWAL_ENCRYPTED_SIZE]),
            })
            .collect();
        let call = IZoneOutbox::finalizeWithdrawalBatchCall {
            count: U256::from(pending.len()),
            blockNumber: header.inner.number,
            encryptedSenders: encrypted_senders,
        };
        Ok(vec![system_tx(
            evm.version().chain_id,
            ZONE_OUTBOX_ADDRESS,
            call.abi_encode(),
        )])
    }
}

/// The Tempo L1 a zone reads.
#[derive(Debug, Clone)]
pub enum L1 {
    /// The same storage at every block.
    State(Arc<L1StateInput>),
    /// A Tempo chain the harness executed, read at each block.
    Chain(Arc<L1Chain>),
    /// The state recorded at each block, zero where none was.
    Recorded(Arc<L1RecordedInput>),
}

/// A Tempo chain the harness executed, which a zone reads.
#[derive(Debug)]
pub struct L1Chain {
    /// The genesis, then each block that applied, by number.
    anchors: Vec<Anchor>,
}

impl L1Chain {
    /// Tempo block `number`, `None` past the last that applied.
    fn anchor(&self, number: u64) -> Option<&Anchor> {
        self.anchors.get(usize::try_from(number).ok()?)
    }
}

impl L1 {
    /// The L1 `input` describes: the same storage at every block.
    pub fn state(input: L1StateInput) -> Self {
        Self::State(Arc::new(input))
    }

    /// The state `input` recorded at each block.
    pub fn recorded(input: L1RecordedInput) -> Self {
        Self::Recorded(Arc::new(input))
    }

    /// A Tempo chain's `anchors`, from its genesis.
    pub fn chain(anchors: Vec<Anchor>) -> Self {
        assert!(!anchors.is_empty(), "a Tempo chain has a genesis");
        Self::Chain(Arc::new(L1Chain { anchors }))
    }

    /// The accounts L1 holds a nonzero commitment for, at any block.
    pub(crate) fn committed(&self) -> Vec<Address> {
        match self {
            Self::State(state) => state
                .commitments
                .iter()
                .filter(|(_, commitment)| !commitment.is_zero())
                .map(|(address, _)| *address)
                .collect(),
            Self::Recorded(recorded) => recorded
                .blocks
                .values()
                .flat_map(|state| &state.commitments)
                .filter(|(_, commitment)| !commitment.is_zero())
                .map(|(address, _)| *address)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            Self::Chain(chain) => chain
                .anchors
                .iter()
                .flat_map(|anchor| {
                    anchor.accounts().filter_map(|(address, info)| {
                        let commitment = account_config_commitment(info, anchor.spec()).ok()?;
                        (!commitment.is_zero()).then_some(*address)
                    })
                })
                .collect(),
        }
    }
}

impl L1StorageReader for L1 {
    fn read_l1_storage(
        &self,
        account: Address,
        slot: B256,
        block_number: u64,
    ) -> Result<B256, L1StateError> {
        match self {
            Self::State(state) => Ok(state.storage(&account, slot)),
            Self::Recorded(recorded) => Ok(recorded
                .at(block_number)
                .map(|state| state.storage(&account, slot))
                .unwrap_or_default()),
            Self::Chain(chain) => match chain.anchor(block_number) {
                Some(anchor) => Ok(anchor.storage(&account, slot)),
                None => Err(L1StateError::StorageUnavailable {
                    account,
                    slot,
                    block_number,
                    reason: "no such Tempo block".to_string(),
                }),
            },
        }
    }

    fn read_l1_commitment(
        &self,
        account: Address,
        block_number: u64,
    ) -> Result<B256, L1StateError> {
        match self {
            Self::State(state) => Ok(state.commitment(&account)),
            Self::Recorded(recorded) => Ok(recorded
                .at(block_number)
                .map(|state| state.commitment(&account))
                .unwrap_or_default()),
            Self::Chain(chain) => {
                let unavailable = |reason| L1StateError::AccountUnavailable {
                    account,
                    block_number,
                    reason,
                };
                let anchor = chain
                    .anchor(block_number)
                    .ok_or_else(|| unavailable("no such Tempo block".to_string()))?;
                match anchor.account(&account) {
                    Some(info) => account_config_commitment(info, anchor.spec())
                        .map_err(|err| unavailable(err.to_string())),
                    None => Ok(B256::ZERO),
                }
            }
        }
    }
}

/// Calls the view `call` on `to` as the system sender, without committing.
fn view<C: SolCall>(
    evm: &mut TempoEvm<'_>,
    to: Address,
    call: C,
) -> Result<C::Return, BlockExecutionError> {
    let fail = |why: String| BlockValidationError::msg(why).into();
    let result = evm
        .system_call(
            SystemTx::new(to, call.abi_encode().into()).with_caller(TEMPO_SYSTEM_TX_SENDER),
        )
        .map_err(|err| fail(format!("{} view failed: {err:?}", C::SIGNATURE)))?;
    if !result.result().status {
        return Err(fail(format!("{} view reverted", C::SIGNATURE)));
    }
    C::abi_decode_returns(&result.discard().output)
        .map_err(|err| fail(format!("{} view returned garbage: {err}", C::SIGNATURE)))
}

/// A system transaction calling `to` with `input`, as the sequencer builds them.
fn system_tx(chain_id: u64, to: Address, input: Vec<u8>) -> Recovered<TempoTxEnvelope> {
    let tx = TxLegacy {
        chain_id: Some(chain_id),
        nonce: 0,
        gas_price: 0,
        gas_limit: 0,
        to: to.into(),
        value: U256::ZERO,
        input: input.into(),
    };
    Recovered::new_unchecked(
        TempoTxEnvelope::Legacy(tx.into_signed(TEMPO_SYSTEM_TX_SIGNATURE)),
        TEMPO_SYSTEM_TX_SENDER,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use test_case::test_case;

    const OWNER: Address = address!("0000000000000000000000000000000000001111");
    const OTHER: Address = address!("0000000000000000000000000000000000002222");

    #[test_case(PATH_USD_ADDRESS, ITIP20::balanceOfCall { account: OWNER }.abi_encode() => OWNER)]
    #[test_case(PATH_USD_ADDRESS, ITIP20::totalSupplyCall {}.abi_encode() => Address::ZERO)]
    #[test_case(ACCOUNT_KEYCHAIN_ADDRESS, IAccountKeychain::getKeyCall { account: OWNER, keyId: OTHER }.abi_encode() => OWNER)]
    fn views_run_as_the_account_a_scoped_getter_reads(target: Address, data: Vec<u8>) -> Address {
        Zone::new(L1::state(L1StateInput::default()), [], []).view_caller(target, &data)
    }
}

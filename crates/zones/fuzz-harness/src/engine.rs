//! The zone [`Engine`]: a zone's chain spec, EVM and consensus, its genesis, and the system
//! transactions its sequencer opens and closes every block with.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    mem,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use alloy_consensus::{
    Header, Sealable as _, SignableTransaction as _, Transaction as _, TxLegacy,
    transaction::Recovered,
};
use alloy_genesis::Genesis;
use alloy_primitives::{Address, B256, Bytes, Log, U256, b256, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue as _};
use evm2::evm::{Db, DynDatabase, SystemTx};
use eyre::OptionExt as _;
use invariants_core::{Frame, Report};
use reth_evm::{BlockExecutionError, BlockValidationError, Database};
use reth_primitives_traits::SealedHeader;
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork};
use tempo_contracts::{
    precompiles::{IAccountKeychain, INonce, IStorageCredits, ITIP20},
    zones::{
        ChaumPedersenProof, DecryptionData, DepositType, EnabledToken, IZoneInbox, IZoneOutbox,
        LegacyWithdrawalBounceBackProcessed, QueuedDeposit, WithdrawalBounceBackDeposit,
        WithdrawalBounceBackProcessed, tempo_state::TempoState,
    },
};
use tempo_evm::TempoEvm;
use tempo_fuzz_engine::{
    Anchor, Area, CallState, Chain, Engine, GenesisState, Rejection, StepState, chain_spec_on,
};
use tempo_fuzz_types::{
    BlockContextInput, BlockHeaderInput, ChainSpecInput, ErrorClass, HarnessInputKind,
    InvariantInfo, PreState, StateInput, TempoBlock, TempoBlockchainInput, TempoHarnessInput,
};
use tempo_invariants::zone_protocol::{CallEnd, Forged};

use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, STORAGE_CREDITS_ADDRESS,
    storage::account_config_commitment,
    tip20::is_tip20_prefix,
    zone_factory::{portal::slots as portal_slots, portal_address},
};
use tempo_primitives::{
    TempoHeader, TempoTxEnvelope,
    transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
};
use zone_chainspec::ZoneChainSpec;
use zone_evm::{
    L1OverlayDB, ZoneConsensus, ZoneDbError, ZoneEvmConfig, build_advance_tempo_tx_from_parts,
};
use zone_l1::{EncryptionKeyRing, L1BlockDeposits, L1PortalEvents, PreparedL1Block};
use zone_precompiles::{
    L1StateError, L1StorageReader,
    ecies::AUTHENTICATED_WITHDRAWAL_ENCRYPTED_SIZE,
    tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_HASH},
};
use zone_primitives::constants::{
    TEMPO_STATE_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS, decode_zone_chain_id,
    zone_chain_id,
};

use crate::{
    accounts::{self, AccountChecks, Last},
    memo::Memo,
    protocol,
    types::{AdvanceFault, ForgedAdvance, L1RecordedInput, L1StateInput},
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

/// The secp256k1 private key the sequencer of a zone on a Tempo chain decrypts deposits with:
/// account 0 of the `test test ... junk` mnemonic, the zone dev node's default key. A Tempo chain
/// registers it with `ZonePortal.setSequencerEncryptionKey` for deposits to reach the zone.
pub const SEQUENCER_ENCRYPTION_KEY: B256 =
    b256!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");

/// Portal work prepared for an import, by a hash of what it was prepared from.
static PREPARED: Memo<B256, PreparedL1Block> = Memo::new(256);

thread_local! {
    /// Runs the sequencer's deposit preparation, which is async, on the harness's thread.
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a current-thread runtime builds");
}

/// A zone reading `l1`, executed as its node executes it.
#[derive(Debug, Clone)]
pub struct Zone {
    l1: L1,
    /// The zone genesis, anchored to the Tempo genesis on a Tempo chain.
    genesis: Cow<'static, GenesisState>,
    /// The TIP-1154 account checks, over the zone's system contracts, `watched` and the accounts
    /// `l1` commits to.
    accounts: AccountChecks,
    /// Whether the block being built imported deposits, which its close must finalize a batch for.
    imported_deposits: Arc<AtomicBool>,
    /// The forged `advanceTempo` calls to simulate, as [`crate::ZoneHarnessInput::forged`].
    forged: Arc<[ForgedAdvance]>,
    /// How each forged `advanceTempo` simulated since the last step ended, which that step's
    /// checks judge.
    probed: Arc<Mutex<Vec<Forged>>>,
    /// Read permissions observed at call entry, keyed by the transaction's trace frame index.
    read_permissions: Arc<Mutex<BTreeMap<usize, bool>>>,
    /// The forged `advanceTempo` calls built for the block opening, for the engine to simulate.
    forging: Arc<Mutex<Vec<Forging>>>,
    /// The Tempo headers each checkpoint-only zone block imports, by the block's number.
    checkpoints: Arc<BTreeMap<u64, u64>>,
    /// The hardfork of the last step checked, which tells a step that crosses into T15.
    last_spec: Arc<Mutex<Option<TempoHardfork>>>,
    /// Where a zone started at T15 keeps its predeploys' code after its first step, as
    /// [`T15_START`] reads it.
    recorder: Option<Arc<Mutex<Option<Codes>>>>,
}

/// Code hashes by account.
type Codes = BTreeMap<Address, B256>;

/// The code hash at each predeploy of a zone started at T15, after the first step of its first
/// block: what a zone that crosses into T15 holds at its first T15 step too.
static T15_START: LazyLock<Codes> = LazyLock::new(|| {
    let recorder = Arc::new(Mutex::new(None));
    let mut zone = Zone::new(L1::state(L1StateInput::default()), [], []);
    zone.recorder = Some(Arc::clone(&recorder));
    let hardforks = TempoHardfork::VARIANTS
        .iter()
        .map(|&fork| {
            let activation = if fork <= TempoHardfork::T15 {
                0
            } else {
                u64::MAX / 2
            };
            (fork, activation)
        })
        .collect();
    let block = TempoBlock {
        header: BlockHeaderInput::Context(BlockContextInput {
            hardfork: TempoHardfork::T15,
            ..Default::default()
        }),
        txs: Vec::new(),
        senders: Vec::new(),
    };
    let input = TempoHarnessInput::Blockchain(TempoBlockchainInput {
        chain_spec: ChainSpecInput {
            chain_id: zone_chain_id(1_337, 1).expect("zone 1 has a chain ID"),
            hardforks,
        },
        pre_state: PreState::Genesis(StateInput::default()),
        blocks: vec![block].try_into().expect("one block"),
    });
    let _ = tempo_fuzz_engine::run(&zone, input);
    recorder
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
        .expect("a zone started at T15 runs its first block")
});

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
            imported_deposits: Default::default(),
            forged: Arc::new([]),
            probed: Default::default(),
            read_permissions: Default::default(),
            forging: Default::default(),
            checkpoints: Default::default(),
            last_spec: Default::default(),
            recorder: None,
        }
    }

    /// The zone, opening each block `checkpoints` names with `advanceTempoHeaders` over as many
    /// Tempo headers as it gives.
    pub fn checkpointing(mut self, checkpoints: BTreeMap<u64, u64>) -> Self {
        self.checkpoints = Arc::new(checkpoints);
        self
    }

    /// How many Tempo headers the checkpoint-only zone blocks directly before zone block `block`
    /// imported, whose portal work it owes.
    fn skipped_before(&self, block: u64) -> u64 {
        (0..block)
            .rev()
            .map_while(|number| self.checkpoints.get(&number))
            .sum()
    }

    /// `advanceTempoHeaders` over the `count` Tempo headers from `number`, the child of the one
    /// whose hash the zone holds, `parent_hash`: on a Tempo chain the blocks that applied,
    /// otherwise headers made up at zone block `header`'s timestamp.
    fn checkpoint(
        &self,
        header: &TempoHeader,
        number: u64,
        parent_hash: B256,
        count: u64,
        chain_id: u64,
    ) -> Result<Recovered<TempoTxEnvelope>, BlockExecutionError> {
        let headers = match &self.l1 {
            L1::Chain(chain) => (number..number.saturating_add(count))
                .map(|number| {
                    chain
                        .anchor(number)
                        .map(|anchor| anchor.header().clone())
                        .ok_or_else(|| {
                            BlockValidationError::msg(format!(
                                "no Tempo block {number} to checkpoint"
                            ))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?,
            L1::State(_) | L1::Recorded(_) => {
                let mut parent_hash = parent_hash;
                (number..number.saturating_add(count))
                    .map(|number| {
                        let made_up = TempoHeader {
                            inner: Header {
                                number,
                                parent_hash,
                                timestamp: header.inner.timestamp,
                                ..Default::default()
                            },
                            timestamp_millis_part: header.timestamp_millis_part,
                            ..Default::default()
                        };
                        parent_hash = made_up.hash_slow();
                        made_up
                    })
                    .collect()
            }
        };
        let call = IZoneInbox::advanceTempoHeadersCall {
            headers: headers
                .iter()
                .map(|header| Bytes::from(alloy_rlp::encode(header)))
                .collect(),
        };
        Ok(system_tx(chain_id, ZONE_INBOX_ADDRESS, call.abi_encode()))
    }

    /// The zone, simulating `forged` before the blocks they name open.
    pub fn forging(mut self, forged: Vec<ForgedAdvance>) -> Self {
        self.forged = forged.into();
        self
    }

    /// Builds each forged `advanceTempo` for zone block `block`, changing `advance`, the one the
    /// harness opens it with, for the engine to simulate as [`Engine::probes`].
    fn forge(&self, block: u64, advance: &Advance, chain_id: u64) {
        let forging = self
            .forged
            .iter()
            .filter(|forged| forged.block == block)
            .filter_map(|forged| {
                let call = advance.forged(forged.fault, forged.entry)?;
                Some((forged.fault, call.tx(chain_id)))
            })
            .collect();
        *self
            .forging
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = forging;
    }
}

/// A forged `advanceTempo` built for a block's opening: its fault and the call.
type Forging = (AdvanceFault, Recovered<TempoTxEnvelope>);

/// The parts of an `advanceTempo` call.
#[derive(Clone)]
struct Advance {
    header: TempoHeader,
    deposits: Vec<QueuedDeposit>,
    decryptions: Vec<DecryptionData>,
    enabled_tokens: Vec<EnabledToken>,
}

impl Advance {
    fn tx(&self, chain_id: u64) -> Recovered<TempoTxEnvelope> {
        build_advance_tempo_tx_from_parts(
            &self.header,
            self.deposits.clone(),
            self.decryptions.clone(),
            self.enabled_tokens.clone(),
            chain_id,
        )
    }

    /// This call with `fault` at `entry`; `None` when it has no entry the fault changes.
    fn forged(&self, fault: AdvanceFault, entry: u32) -> Option<Self> {
        let pick = |len: usize| (len != 0).then(|| entry as usize % len);
        let mut call = self.clone();
        match fault {
            AdvanceFault::DropDecryption => {
                call.decryptions.remove(pick(call.decryptions.len())?);
            }
            AdvanceFault::ExtraDecryption => {
                let extra = match pick(call.decryptions.len()) {
                    Some(index) => call.decryptions[index].clone(),
                    None => DecryptionData {
                        sharedSecret: B256::ZERO,
                        sharedSecretYParity: 0,
                        cpProof: ChaumPedersenProof {
                            s: B256::ZERO,
                            c: B256::ZERO,
                        },
                    },
                };
                call.decryptions.push(extra);
            }
            AdvanceFault::CorruptProofs => {
                pick(call.decryptions.len())?;
                for decryption in &mut call.decryptions {
                    decryption.cpProof.s.0[31] ^= 1;
                }
            }
            AdvanceFault::DropDeposit => {
                call.deposits.remove(pick(call.deposits.len())?);
            }
            AdvanceFault::AlterDeposit => {
                let index = pick(call.deposits.len())?;
                let data = call.deposits[index].depositData.to_vec();
                let byte = pick(data.len())?;
                let mut data = data;
                data[byte] ^= 1;
                call.deposits[index].depositData = data.into();
            }
            AdvanceFault::ExtraDeposit => {
                let extra = match pick(call.deposits.len()) {
                    Some(index) => call.deposits[index].clone(),
                    None => QueuedDeposit {
                        depositType: DepositType::WithdrawalBounceBack,
                        depositData: WithdrawalBounceBackDeposit {
                            token: tempo_contracts::precompiles::PATH_USD_ADDRESS,
                            to: Address::ZERO,
                            amount: 0,
                        }
                        .abi_encode()
                        .into(),
                        rejected: false,
                    },
                };
                call.deposits.push(extra);
            }
            AdvanceFault::DropEnabledToken => {
                call.enabled_tokens.remove(pick(call.enabled_tokens.len())?);
            }
            AdvanceFault::ExtraEnabledToken => {
                let extra = match pick(call.enabled_tokens.len()) {
                    Some(index) => call.enabled_tokens[index].clone(),
                    None => EnabledToken {
                        token: tempo_contracts::precompiles::PATH_USD_ADDRESS,
                        name: "pathUSD".into(),
                        symbol: "pathUSD".into(),
                        currency: "USD".into(),
                    },
                };
                call.enabled_tokens.push(extra);
            }
            AdvanceFault::WrongParent => {
                call.header.inner.parent_hash.0[31 - entry as usize % 32] ^= 1;
            }
            AdvanceFault::WrongNumber => {
                call.header.inner.number = call
                    .header
                    .inner
                    .number
                    .checked_add(1 + u64::from(entry % 4))?;
            }
        }
        Some(call)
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
                | Area::AccountLiveness
        )
    }

    fn genesis(&self) -> &GenesisState {
        &self.genesis
    }

    fn call_observer(&self) -> impl FnMut(usize, &Frame, &mut CallState<'_, '_>) + 'static {
        let permissions = Arc::clone(&self.read_permissions);
        move |index, frame, state| {
            let mut permissions = permissions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if index == 0 {
                permissions.clear();
            }
            if let Some(allowed) = protocol::read_permission(frame, state) {
                permissions.insert(index, allowed);
            }
        }
    }

    fn check_step(
        &self,
        last: &mut Last,
        state: &StepState<'_, Self::EvmConfig>,
        report: &mut Report,
    ) {
        self.accounts.check(last, state, report);
        let spec = state.env().spec;
        let previous = self
            .last_spec
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(spec);
        if let Some(recorder) = &self.recorder
            && !state.start()
        {
            let mut recorded = recorder
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if recorded.is_none() {
                *recorded = Some(protocol::predeploy_codes(state));
            }
        }
        // The first step at T15 after one before it, which T15_START judges.
        let crossed =
            !state.start() && spec.is_t15() && previous.is_some_and(|spec| !spec.is_t15());
        let forged = mem::take(
            &mut *self
                .probed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        let read_permissions = mem::take(
            &mut *self
                .read_permissions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        protocol::check(
            state,
            forged,
            &read_permissions,
            crossed.then(|| &*T15_START),
            report,
        );
    }

    /// The sequencer leaves out the transactions the zone rejects.
    fn skips_invalid_txs(&self) -> bool {
        true
    }

    /// The sequencer adds TIP-1094 key initialization itself, which the zone executor admits only
    /// directly after advanceTempo, once per block and in canonical encoding.
    fn keeps_system_tx(&self, tx: &TempoTxEnvelope) -> bool {
        tx.to() == Some(ZONE_INBOX_ADDRESS)
            && tx
                .input()
                .starts_with(&IZoneInbox::initializeVirtualAddressKeyCall::SELECTOR)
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

    fn probes(&self) -> Vec<Recovered<TempoTxEnvelope>> {
        self.forging
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|(_, tx)| tx.clone())
            .collect()
    }

    /// Keeps how each forged `advanceTempo` ended for the block's first step, leaving out those
    /// whose end the pre-state cannot tell.
    fn probed(&self, ends: Vec<Option<(bool, Vec<Log>)>>) {
        let forging = mem::take(
            &mut *self
                .forging
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        let mut probed = self
            .probed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for ((fault, _), end) in forging.into_iter().zip(ends) {
            let Some((status, logs)) = end else {
                continue;
            };
            let credited = decrypted_credits(&logs);
            probed.push(Forged {
                fault: fault.name(),
                refunds: fault == AdvanceFault::CorruptProofs,
                end: if status {
                    CallEnd::Returned
                } else {
                    CallEnd::Failed
                },
                credited,
            });
        }
    }

    /// `advanceTempo` to the direct child of the Tempo block the zone last imported. On a Tempo
    /// chain it imports that block's header with the portal work the sequencer would, as
    /// `L1Chain::portal_work` prepares it, including what the checkpoint-only blocks before it
    /// deferred; otherwise a header made up at the zone block's timestamp, with no deposits,
    /// decryptions or newly enabled tokens. A checkpoint-only block opens with
    /// `advanceTempoHeaders` instead, as `Zone::checkpoint` builds it.
    fn open_block(
        &self,
        evm: &mut TempoEvm<'_>,
        header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        let chain_id = evm.version().chain_id;
        let parent_hash = view(evm, TEMPO_STATE_ADDRESS, TempoState::tempoBlockHashCall {})?;
        let number = view(
            evm,
            TEMPO_STATE_ADDRESS,
            TempoState::tempoBlockNumberCall {},
        )?
        .checked_add(1)
        .ok_or_else(|| BlockValidationError::msg("the next Tempo block number overflows"))?;
        if let Some(&count) = self.checkpoints.get(&header.inner.number) {
            self.imported_deposits.store(false, Ordering::Relaxed);
            return Ok(vec![self.checkpoint(
                header,
                number,
                parent_hash,
                count,
                chain_id,
            )?]);
        }
        let skipped = self.skipped_before(header.inner.number);
        let advance = match &self.l1 {
            L1::State(_) | L1::Recorded(_) => Advance {
                header: TempoHeader {
                    inner: Header {
                        number,
                        parent_hash,
                        timestamp: header.inner.timestamp,
                        ..Default::default()
                    },
                    timestamp_millis_part: header.timestamp_millis_part,
                    ..Default::default()
                },
                deposits: Vec::new(),
                decryptions: Vec::new(),
                enabled_tokens: Vec::new(),
            },
            L1::Chain(chain) => {
                let (_, zone_id) = decode_zone_chain_id(chain_id)
                    .map_err(|err| BlockValidationError::msg(err.to_string()))?;
                let processed = view(
                    evm,
                    ZONE_INBOX_ADDRESS,
                    IZoneInbox::processedDepositNumberCall {},
                )?;
                let mut prepared = chain
                    .portal_work(number, portal_address(zone_id), processed, skipped)
                    .map_err(|err| {
                        BlockValidationError::msg(format!(
                            "the sequencer cannot import Tempo block {number}: {err:#}"
                        ))
                    })?;
                screen_virtual_deposits(&mut prepared.queued_deposits);
                Advance {
                    header: prepared.header.header().clone(),
                    deposits: prepared.queued_deposits,
                    decryptions: prepared.decryptions,
                    enabled_tokens: prepared.enabled_tokens,
                }
            }
        };
        // The sequencer also finalizes a batch in the first full block after checkpoint-only ones.
        self.imported_deposits.store(
            !advance.deposits.is_empty() || skipped != 0,
            Ordering::Relaxed,
        );
        self.forge(header.inner.number, &advance, chain_id);
        Ok(vec![advance.tx(chain_id)])
    }

    /// `finalizeWithdrawalBatch` over the withdrawals the block left pending, as the sequencer
    /// closes a block that requested any, imported deposits or follows checkpoint-only blocks.
    /// Any other block, and a checkpoint-only one, needs no batch.
    fn close_block(
        &self,
        evm: &mut TempoEvm<'_>,
        header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        if self.checkpoints.contains_key(&header.inner.number) {
            return Ok(Vec::new());
        }
        let pending = view(
            evm,
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::getPendingWithdrawalsCall {},
        )?;
        // The sequencer finalizes a batch, empty or not, in every block that imports deposits.
        let imported_deposits = self.imported_deposits.swap(false, Ordering::Relaxed);
        if pending.is_empty() && !imported_deposits {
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
    /// The logs each block's transactions emitted, in order, by number: the genesis emitted none.
    logs: Vec<Vec<Log>>,
}

impl L1Chain {
    /// Tempo block `number`, `None` past the last that applied.
    fn anchor(&self, number: u64) -> Option<&Anchor> {
        self.anchors.get(usize::try_from(number).ok()?)
    }

    /// The portal work a sequencer imports with Tempo block `number`, a full import, into a zone
    /// whose inbox processed the first `processed` entries of `portal`'s deposit queue, prepared
    /// as its node prepares it ([`L1BlockDeposits::prepare_many`]). The `skipped` Tempo blocks
    /// before `number` were imported by checkpoint-only zone blocks, which left their portal work
    /// to this import.
    ///
    /// The node reads the portal's events from each block's logs and binds each encryption key the
    /// portal registers to the private key it holds, [`SEQUENCER_ENCRYPTION_KEY`]; one it does not
    /// hold stops it. It owes the queue entries Tempo appended up to `number` that the zone has not
    /// processed: those an earlier import deferred, then the block's own, up to the end of the
    /// range the portal lets one import take from T15 (all of them before). It imports the tokens
    /// the skipped blocks and this one enable, and decrypts each deposit to the key it names, or
    /// proves the failure. Deferred work goes first, as one block at the Tempo block before
    /// `number`, present whenever deposits or skipped blocks are owed.
    fn portal_work(
        &self,
        number: u64,
        portal: Address,
        processed: u64,
        skipped: u64,
    ) -> eyre::Result<PreparedL1Block> {
        let anchor = self
            .anchor(number)
            .ok_or_eyre("no Tempo block to advance to")?;
        let keys = EncryptionKeyRing::new([k256::SecretKey::from_slice(
            SEQUENCER_ENCRYPTION_KEY.as_slice(),
        )?]);
        let mut rotations = Vec::new();
        let mut entries = 0;
        let mut deferred = Vec::new();
        let mut deferred_tokens = Vec::new();
        let mut current = L1PortalEvents::default();
        for (block, logs) in (0..=number).zip(&self.logs).skip(1) {
            let mut events = L1PortalEvents::default();
            for log in logs.iter().filter(|log| log.address == portal) {
                let log = alloy_rpc_types_eth::Log {
                    inner: log.clone(),
                    block_number: Some(block),
                    ..Default::default()
                };
                events.push_log(&log, block)?;
            }
            for rotation in &events.encryption_key_rotations {
                keys.apply_rotation(rotation)?;
            }
            rotations.extend(events.encryption_key_rotations.iter().cloned());
            for deposit in events.deposits {
                entries += 1;
                if entries <= processed {
                    continue;
                }
                match block < number {
                    true => deferred.push(deposit),
                    false => current.deposits.push(deposit),
                }
            }
            if block == number {
                current.enabled_tokens = events.enabled_tokens;
            } else if block + skipped >= number {
                deferred_tokens.extend(events.enabled_tokens);
            }
        }

        let owed = deferred.len() + current.deposits.len();
        let range = match anchor.spec().is_t15() {
            true => {
                let word = |slot: U256| U256::from_be_bytes(anchor.storage(&portal, slot.into()).0);
                zone_l1::range_len(
                    word(portal_slots::DEPOSIT_COUNT),
                    word(portal_slots::DEPOSIT_BUCKETS),
                    word(portal_slots::DEPOSIT_BUCKET_BASE),
                    owed,
                )?
            }
            false => owed,
        };
        // Deferred entries first, as one block at the import that deferred them, then the block's.
        let mut work = Vec::with_capacity(2);
        if !deferred.is_empty() || skipped != 0 {
            let previous = self
                .anchor(number - 1)
                .ok_or_eyre("an earlier Tempo block deferred deposits")?;
            deferred.truncate(range);
            current.deposits.truncate(range - deferred.len());
            work.push(L1BlockDeposits {
                header: SealedHeader::seal_slow(previous.header().clone()),
                events: L1PortalEvents {
                    enabled_tokens: deferred_tokens,
                    ..L1PortalEvents::from_deposits(deferred)
                },
            });
        } else {
            current.deposits.truncate(range);
        }
        work.push(L1BlockDeposits {
            header: SealedHeader::seal_slow(anchor.header().clone()),
            events: current,
        });
        // Mutants that leave the Tempo chain alone owe the same work: decrypting and proving each
        // deposit dominates a run, and preparation is deterministic.
        let key = keccak256(serde_json::to_vec(&(&work, &rotations, portal))?);
        PREPARED.get_or_try_insert(key, || {
            RUNTIME.with(|runtime| {
                runtime.block_on(L1BlockDeposits::prepare_many(work, &keys, portal))
            })
        })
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

    /// A Tempo chain's `anchors`, from its genesis, with the `logs` each block emitted.
    pub fn chain(anchors: Vec<Anchor>, logs: Vec<Vec<Log>>) -> Self {
        assert!(!anchors.is_empty(), "a Tempo chain has a genesis");
        assert_eq!(anchors.len(), logs.len(), "every Tempo block has its logs");
        Self::Chain(Arc::new(L1Chain { anchors, logs }))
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
/// Rejects about one in five virtual deposits, as a sequencer's deposit allowlist would turn
/// away unlisted originators or recipients. Keyed on the deposit's own bytes, so a replayed input
/// screens the same deposits; the inbox must refund each rejected one without resolving it.
fn screen_virtual_deposits(queued: &mut [zone_l1::abi::QueuedDeposit]) {
    for queued in queued {
        if queued.depositType == zone_l1::abi::DepositType::ZoneVirtual
            && alloy_primitives::keccak256(&queued.depositData)[0] < 0x33
        {
            queued.rejected = true;
        }
    }
}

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

/// The credits among `logs` that rest on a decryption: one per `DepositProcessed`, or each TIP-20
/// mint that no `VirtualDepositProcessed` or bounce-back credit, which need none, announces, if
/// more. A mint the inbox made without announcing it counts too.
fn decrypted_credits(logs: &[Log]) -> usize {
    let inbox_events = |events: &[B256]| {
        logs.iter()
            .filter(|log| {
                log.address == ZONE_INBOX_ADDRESS
                    && log
                        .topics()
                        .first()
                        .is_some_and(|topic| events.contains(topic))
            })
            .count()
    };
    let deposits = inbox_events(&[IZoneInbox::DepositProcessed::SIGNATURE_HASH]);
    let undecrypted = inbox_events(&[
        IZoneInbox::VirtualDepositProcessed::SIGNATURE_HASH,
        WithdrawalBounceBackProcessed::SIGNATURE_HASH,
        LegacyWithdrawalBounceBackProcessed::SIGNATURE_HASH,
    ]);
    let mints = logs
        .iter()
        .filter(|log| {
            is_tip20_prefix(log.address)
                && log.topics().first() == Some(&ITIP20::Mint::SIGNATURE_HASH)
        })
        .count();
    deposits.max(mints.saturating_sub(undecrypted))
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

    const MINT: B256 = ITIP20::Mint::SIGNATURE_HASH;
    const DEPOSIT: B256 = IZoneInbox::DepositProcessed::SIGNATURE_HASH;
    const VIRTUAL: B256 = IZoneInbox::VirtualDepositProcessed::SIGNATURE_HASH;
    const BOUNCE_BACK: B256 = WithdrawalBounceBackProcessed::SIGNATURE_HASH;
    const LEGACY_BOUNCE_BACK: B256 = LegacyWithdrawalBounceBackProcessed::SIGNATURE_HASH;

    /// The decrypted credits of logs with these first topics: pathUSD's mints and the inbox's
    /// events.
    #[test_case(&[] => 0)]
    #[test_case(&[MINT, DEPOSIT] => 1)]
    #[test_case(&[MINT, VIRTUAL] => 0)]
    #[test_case(&[MINT, BOUNCE_BACK] => 0)]
    #[test_case(&[MINT, LEGACY_BOUNCE_BACK] => 0)]
    #[test_case(&[MINT] => 1)]
    #[test_case(&[MINT, VIRTUAL, MINT] => 1)]
    #[test_case(&[DEPOSIT] => 1)]
    fn decrypted_credits_count_deposits_and_unannounced_mints(events: &[B256]) -> usize {
        let logs: Vec<Log> = events
            .iter()
            .map(|&event| {
                let address = if event == MINT {
                    PATH_USD_ADDRESS
                } else {
                    ZONE_INBOX_ADDRESS
                };
                Log::new_unchecked(address, vec![event], Bytes::new())
            })
            .collect();
        decrypted_credits(&logs)
    }
}

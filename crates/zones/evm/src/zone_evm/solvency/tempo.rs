//! Tempo with the real portal.

use super::*;

sol! {
    /// What a sequencer signs to settle a batch.
    struct SettlementAttestation {
        uint32 zoneId;
        uint64 sequencerSetVersion;
        uint256 zoneHeight;
        uint256 withdrawalBatchIndex;
        address verifier;
        uint64 tempoBlockNumber;
        uint64 anchorBlockNumber;
        bytes32 anchorBlockHash;
        bytes32 blockTransitionHash;
        bytes32 depositQueueTransitionHash;
        bytes32 tokenEnablementTransitionHash;
        bytes32 withdrawalQueueHash;
        bytes32 verifierConfigHash;
    }
}

const CHAIN_ID: u64 = 1;
/// Makes the fee for returning a failed deposit a thousandth of the gas that the portal charges.
const BASE_FEE: u64 = 1_000_000_000;

/// The storage of Tempo after each of its blocks. The zone reads it at the block it has imported.
#[derive(Clone, Default)]
pub(super) struct History(Arc<Mutex<BTreeMap<u64, Storage>>>);

impl L1StorageReader for History {
    fn read_l1_storage(
        &self,
        account: Address,
        slot: B256,
        block_number: u64,
    ) -> Result<B256, L1StateError> {
        let blocks = self.0.lock().unwrap();
        Ok(word(&blocks[&block_number], account, slot.into()).into())
    }

    fn read_l1_commitment(&self, _: Address, _: u64) -> Result<B256, L1StateError> {
        Ok(B256::ZERO)
    }
}

/// A zone block that the portal has not settled.
pub(super) struct Batch {
    /// The Tempo block that it imported.
    pub(super) tempo_block: u64,
    /// Entries of the deposit queue that the zone has processed after it.
    pub(super) processed: u64,
    pub(super) withdrawal_queue_hash: B256,
}

pub(super) struct Tempo {
    evm: TempoEvm<'static>,
    /// The open block.
    header: TempoHeader,
    /// What the portal did in the open block.
    events: L1PortalEvents,
    pub(super) history: History,
    pub(super) portal: Address,
    pub(super) tokens: [Address; TOKENS],
    /// The policy of each token, which refuses the blocked accounts. They are in `blocked`.
    policies: [u64; TOKENS],
    /// By token, the policies with the accounts that cannot send and that cannot receive.
    blocked: [[u64; 2]; TOKENS],
    sequencer: PrivateKeySigner,
    /// Settled zone blocks.
    height: u64,
    settled_deposits: u64,
}

impl Tempo {
    /// Starts Tempo with a portal, whose zone accepts only the holders if it is `closed`, and with
    /// tokens that everybody has.
    pub(super) fn new(closed: bool) -> Self {
        let spec = TempoHardfork::T17;
        let mut version = tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
        version.chain_id = CHAIN_ID;
        version.features.remove(EvmFeatures::BALANCE_CHECK);
        version.features.remove(EvmFeatures::BALANCE_TOP_UP);
        let env = TempoEvmEnv {
            spec,
            version,
            block: Default::default(),
        };
        let evm =
            ConfigureEvm::evm_with_env(&TempoEvmConfig::moderato(), InMemoryDB::default(), env);
        let mut tempo = Self {
            evm,
            header: TempoHeader::default(),
            events: L1PortalEvents::default(),
            history: History::default(),
            portal: portal_address(ZONE_ID),
            tokens: Default::default(),
            policies: Default::default(),
            blocked: Default::default(),
            sequencer: sequencer(),
            height: 0,
            settled_deposits: 0,
        };

        let precompile = Bytes::from_static(&[0xef]);
        for (address, code) in [
            (ZONE_PORTAL_IMPL_ADDRESS, T17_ZONE_PORTAL_RUNTIME),
            (ZONE_MESSENGER_ADDRESS, ZONE_MESSENGER_RUNTIME),
            (HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE.clone()),
            (STORAGE_CREDITS_ADDRESS, precompile.clone()),
            (ZONE_FACTORY_ADDRESS, precompile),
        ] {
            let account = AccountInfo::default().with_code(Bytecode::new_raw(code));
            tempo
                .evm
                .overlay_db_mut()
                .insert_account_info(&address, account);
        }
        // The next zone ID and the owner.
        let factory = U256::from(ZONE_ID) | U256::from_be_slice(ADMIN.as_slice()) << 32;
        tempo.evm.overlay_db_mut().insert_account_storage(
            &ZONE_FACTORY_ADDRESS,
            &U256::ZERO,
            &factory,
        );
        tempo.seal(0);
        tempo.create_tokens();
        tempo.create_zone(closed);
        tempo
    }

    fn create_tokens(&mut self) {
        let portal = self.portal;
        self.tokens = StorageCtx::enter_evm(&mut self.evm, || {
            TIP20Setup::path_usd(ADMIN).apply()?;
            let mut tokens = [Address::ZERO; TOKENS];
            for (i, token) in tokens.iter_mut().enumerate() {
                let mut setup = TIP20Setup::create("Token", "TKN", ADMIN)
                    .with_salt(B256::with_last_byte(i as u8))
                    .with_issuer(ADMIN)
                    .with_role(ADMIN, PAUSE_ROLE)
                    .with_role(ADMIN, UNPAUSE_ROLE)
                    .with_role(ISSUER, BURN_AT_ROLE)
                    .with_role(ISSUER, keccak256("CORPORATE_ACTION_ROLE"))
                    .with_role(ISSUER, keccak256("FORCED_TRANSFER_ROLE"))
                    .with_mint(ISSUER, U256::from(u128::MAX / 4));
                for account in TEMPO_ACCOUNTS {
                    if account != ISSUER {
                        setup = setup.with_mint(account, U256::from(1_000_000_000 * ONE_TOKEN[i]));
                    }
                    setup = setup.with_approval(account, portal, U256::MAX);
                }
                *token = setup.apply()?.address();
            }
            tempo_precompiles::Result::Ok(tokens)
        })
        .unwrap();

        for i in 0..TOKENS {
            let mut create = |call: Vec<u8>| -> u64 {
                let output = self.run(ADMIN, TIP403_REGISTRY_ADDRESS, call).unwrap().1;
                U256::from_be_slice(&output).to()
            };
            let blacklist = ITIP403Registry::createPolicyCall {
                admin: ADMIN,
                policyType: ITIP403Registry::PolicyType::BLACKLIST,
            };
            let [senders, recipients] = [(); 2].map(|()| create(blacklist.abi_encode()));
            let compound = ITIP403Registry::createCompoundPolicyCall {
                senderPolicyId: senders,
                recipientPolicyId: recipients,
                mintRecipientPolicyId: recipients,
            };
            self.policies[i] = create(compound.abi_encode());
            self.blocked[i] = [senders, recipients];
            self.refuse_everybody(i, false);
        }
    }

    fn create_zone(&mut self, closed: bool) {
        let create = IZoneFactory::createZoneCall {
            params: IZoneFactory::CreateZoneParams {
                initialToken: self.tokens[0],
                accessMode: closed,
                gatewayMode: false,
                allowedAccounts: HOLDERS.to_vec(),
                zoneGateways: Vec::new(),
                admin: ADMIN,
                sequencers: vec![self.sequencer.address()],
                threshold: 1,
                rpcUrl: "https://zone.example".to_string(),
            },
        };
        self.call(ADMIN, ZONE_FACTORY_ADDRESS, create).unwrap();
        for token in [self.tokens[1], self.tokens[2], PATH_USD_ADDRESS] {
            self.portal(ADMIN, ZonePortal::enableTokenCall { token })
                .unwrap();
        }
        self.portal(
            ADMIN,
            ZonePortal::setIdentityConfigCall {
                registrar: ADMIN,
                enforced: true,
            },
        )
        .unwrap();
    }

    /// Ends the open block and opens the next one `wait` seconds later. Returns the ended one.
    pub(super) fn seal(&mut self, wait: u64) -> (TempoHeader, L1PortalEvents) {
        let hash = self.header.hash_slow();
        self.history.0.lock().unwrap().insert(
            self.header.inner.number,
            self.evm.overlay_db().cache.storage.clone(),
        );
        let next = TempoHeader {
            inner: Header {
                parent_hash: hash,
                number: self.header.inner.number + 1,
                timestamp: self.header.inner.timestamp + 1 + wait,
                ..Default::default()
            },
            ..Default::default()
        };
        self.evm.set_block(TempoBlockEnv {
            number: U256::from(next.inner.number),
            timestamp: U256::from(next.inner.timestamp),
            gas_limit: U256::from(30_000_000),
            basefee: U256::from(BASE_FEE),
            ..Default::default()
        });
        let record_hash = SystemTx::new(HISTORY_STORAGE_ADDRESS, hash.0.into());
        assert!(self.evm.system_call(record_hash).unwrap().commit().status);
        (
            core::mem::replace(&mut self.header, next),
            core::mem::take(&mut self.events),
        )
    }

    /// Runs a call in the open block. Returns the logs of the portal and the output, or nothing if
    /// the call reverted.
    pub(super) fn run(
        &mut self,
        caller: Address,
        to: Address,
        input: Vec<u8>,
    ) -> Option<(Vec<Log>, Bytes)> {
        let tx = SystemTx::new(to, input.into()).with_caller(caller);
        let result = self.evm.system_call(tx).unwrap().commit();
        if !result.status {
            assert_eq!(result.stop, InstrStop::Revert);
            assert!(!result.output.starts_with(&Panic::SELECTOR), "{result:?}");
            return None;
        }
        let logs: Vec<_> = result
            .logs
            .into_iter()
            .filter(|log| log.address == self.portal)
            .collect();
        for log in &logs {
            let log = zone_l1::alloy_rpc_types_eth::Log {
                inner: log.clone(),
                ..Default::default()
            };
            self.events
                .push_log(&log, self.header.inner.number)
                .unwrap();
        }
        Some((logs, result.output))
    }

    pub(super) fn call(
        &mut self,
        caller: Address,
        to: Address,
        call: impl SolCall,
    ) -> Option<Vec<Log>> {
        self.run(caller, to, call.abi_encode())
            .map(|(logs, _)| logs)
    }

    pub(super) fn portal(&mut self, caller: Address, call: impl SolCall) -> Option<Vec<Log>> {
        self.call(caller, self.portal, call)
    }

    pub(super) fn is_paused(&mut self) -> bool {
        self.view(ZonePortal::pausedCall {})
    }

    fn view<C: SolCall>(&mut self, call: C) -> C::Return {
        let output = self.run(ADMIN, self.portal, call.abi_encode()).unwrap().1;
        C::abi_decode_returns(&output).unwrap()
    }

    /// Lets the policy of `token` refuse `account` as a sender or as a recipient, or ends that.
    pub(super) fn block(&mut self, token: usize, account: Address, receive: bool, blocked: bool) {
        let call = ITIP403Registry::modifyPolicyBlacklistCall {
            policyId: self.blocked[token][usize::from(receive)],
            account,
            restricted: blocked,
        };
        self.call(ADMIN, TIP403_REGISTRY_ADDRESS, call).unwrap();
    }

    /// Switches `token` to the policy that refuses everybody, or back to its own.
    pub(super) fn refuse_everybody(&mut self, token: usize, refuse: bool) {
        let call = ITIP20::changeTransferPolicyIdCall {
            newPolicyId: if refuse {
                REJECT_ALL_POLICY_ID
            } else {
                self.policies[token]
            },
        };
        self.call(ADMIN, self.tokens[token], call).unwrap();
    }

    /// Pauses or resumes `token`.
    pub(super) fn pause(&mut self, token: usize, paused: bool) {
        let token = self.tokens[token];
        if paused {
            self.call(ADMIN, token, ITIP20::pauseCall {}).unwrap();
        } else {
            self.call(ADMIN, token, ITIP20::unpauseCall {}).unwrap();
        }
    }

    /// Settles the zone block `batch`.
    pub(super) fn submit(&mut self, batch: &Batch) {
        let previous = self.view(ZonePortal::blockHashCall {});
        self.height += 1;
        let block_transition = BlockTransition {
            prevBlockHash: previous,
            nextBlockHash: keccak256(previous),
        };
        let deposits = DepositQueueTransition {
            prevProcessedHash: B256::ZERO,
            nextProcessedHash: B256::ZERO,
            prevDepositNumber: self.settled_deposits,
            nextDepositNumber: batch.processed,
        };
        let enabled = TOKENS as u64 + 1;
        let tokens = TokenEnablementTransition {
            prevProcessedTokenCount: if self.height == 1 { 0 } else { enabled },
            nextProcessedTokenCount: enabled,
        };
        let attestation = SettlementAttestation {
            zoneId: ZONE_ID,
            sequencerSetVersion: self.view(ZonePortal::sequencerSetVersionCall {}),
            zoneHeight: U256::from(self.height),
            withdrawalBatchIndex: U256::from(self.height),
            verifier: ZONE_VERIFIER_ADDRESS,
            tempoBlockNumber: batch.tempo_block,
            anchorBlockNumber: batch.tempo_block,
            anchorBlockHash: self.block_hash(batch.tempo_block),
            blockTransitionHash: keccak256(block_transition.abi_encode()),
            depositQueueTransitionHash: keccak256(deposits.abi_encode()),
            tokenEnablementTransitionHash: keccak256(tokens.abi_encode()),
            withdrawalQueueHash: batch.withdrawal_queue_hash,
            verifierConfigHash: keccak256(NO_PROOF_FALLBACK_VERIFIER),
        };
        let domain = eip712_domain! {
            name: "ZonePortal",
            version: "1",
            chain_id: CHAIN_ID,
            verifying_contract: self.portal,
        };
        let signature = self
            .sequencer
            .sign_hash_sync(&attestation.eip712_signing_hash(&domain))
            .unwrap();
        let submit = submitBatchCall {
            tempoBlockNumber: batch.tempo_block,
            recentTempoBlockNumber: 0,
            blockTransition: block_transition,
            depositQueueTransition: deposits,
            tokenEnablementTransition: tokens,
            withdrawalQueueHash: batch.withdrawal_queue_hash,
            verifierConfig: Bytes::from_static(NO_PROOF_FALLBACK_VERIFIER),
            proof: Bytes::new(),
            nextZoneHeight: U256::from(self.height),
            signatures: vec![signature.as_bytes().into()],
        };
        self.portal(self.sequencer.address(), submit).unwrap();
        self.settled_deposits = batch.processed;
    }

    /// Processes the first `withdrawals` of the main queue, whose batch goes on with `rest`. Returns
    /// nothing while the portal is paused.
    pub(super) fn process(
        &mut self,
        withdrawals: Vec<Withdrawal>,
        rest: &[Withdrawal],
    ) -> Option<Vec<Log>> {
        let process = ZonePortal::processWithdrawalsCall {
            withdrawals,
            remainingQueue: Withdrawal::queue_hash(rest),
        };
        self.portal(self.sequencer.address(), process)
    }

    /// The hash of a block, as the portal reads it.
    fn block_hash(&self, number: u64) -> B256 {
        self.word(HISTORY_STORAGE_ADDRESS, U256::from(number))
            .into()
    }

    pub(super) fn word(&self, account: Address, slot: U256) -> U256 {
        word(&self.evm.overlay_db().cache.storage, account, slot)
    }
}

//! A zone that imports one block of Tempo with each block of its own.

use super::*;

/// The key of the deposit service, which the sequencer opens deposits with.
const DEPOSIT_KEY: SymmetricDepositKey = SymmetricDepositKey {
    version: 1,
    aes_key: [1; 32],
    blind_key: [2; 32],
};

/// What happens to money in the zone apart from plain transfers.
#[derive(Debug, PartialEq)]
pub(super) enum ZoneEvent {
    Inbox(ZoneInboxEvent),
    Ledger(ZoneIssuerActionsEvent),
    Withdrawal(IZoneOutbox::WithdrawalRequested),
}

impl ZoneEvent {
    pub(super) fn decode(log: &Log) -> Option<Self> {
        match log.address {
            ZONE_INBOX_ADDRESS => match ZoneInboxEvent::decode_log(log).unwrap().data {
                // The withdrawal that returns a failed deposit counts.
                ZoneInboxEvent::TokenEnabled(_)
                | ZoneInboxEvent::TempoAdvanced_1(_)
                | ZoneInboxEvent::DepositFailed(_) => None,
                event => Some(Self::Inbox(event)),
            },
            ZONE_ISSUER_ACTIONS_ADDRESS => {
                let event = ZoneIssuerActionsEvent::decode_log(log).unwrap();
                Some(Self::Ledger(event.data))
            }
            ZONE_OUTBOX_ADDRESS => {
                let event = IZoneOutbox::WithdrawalRequested::decode_log(log).ok()?;
                Some(Self::Withdrawal(event.data))
            }
            _ => None,
        }
    }

    /// Checks that the zone sends `expected` without a request, and returns it.
    pub(super) fn check(&self, expected: Withdrawal) -> Withdrawal {
        let Self::Withdrawal(event) = self else {
            panic!("{self:?} is not {expected:?}");
        };
        let sent = Withdrawal::from_requested_event(event, B256::ZERO, Bytes::new(), 0);
        assert_eq!(sent, expected);
        sent
    }
}

pub(super) struct Zone {
    config: ZoneEvmConfig<History>,
    db: InMemoryDB,
    number: u64,
    nonces: BTreeMap<Address, u64>,
}

impl Zone {
    /// Starts a zone that has imported the block `anchor` of Tempo.
    pub(super) fn new(history: History, portal: Address, anchor: &TempoHeader) -> Self {
        let mut db = InMemoryDB::default();
        for address in [
            TEMPO_STATE_ADDRESS,
            ZONE_INBOX_ADDRESS,
            ZONE_OUTBOX_ADDRESS,
            ZONE_FEE_MANAGER_ADDRESS,
            TIP403_REGISTRY_ADDRESS,
        ] {
            let code = Bytecode::new_raw(Bytes::from_static(&[0xef]));
            db.insert_account_info(&address, AccountInfo::default().with_code(code));
        }
        for (address, slot, value) in [
            (
                TEMPO_STATE_ADDRESS,
                TEMPO_BLOCK_HASH,
                anchor.hash_slow().into(),
            ),
            (
                ZONE_FEE_MANAGER_ADDRESS,
                zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
                U256::from_be_slice(PATH_USD_ADDRESS.as_slice()),
            ),
        ] {
            db.insert_account_storage(&address, &slot, &value);
        }
        Self {
            config: ZoneEvmConfig::new(
                config(MockL1Reader::default()).chain_spec().clone(),
                history,
                portal,
            ),
            db,
            number: 0,
            nonces: BTreeMap::new(),
        }
    }

    /// Runs a block that imports `tempo` and then does `txs`. Returns what the portal gets of it.
    pub(super) fn block(
        &mut self,
        (tempo, events): (TempoHeader, L1PortalEvents),
        txs: &[Transaction],
        books: &mut Books,
    ) -> Batch {
        self.number += 1;
        let mut env = fee_free_env(TempoHardfork::T17);
        env.block.number = U256::from(self.number);
        env.block.timestamp = U256::from(tempo.inner.timestamp);
        env.block.gas_limit = U256::from(1_000_000_000);
        env.block.beneficiary = HOLDERS[0];
        env.version.features.insert(EvmFeatures::FEE_CHARGE);
        let block = Default::default();
        let mut executor = ZoneBlockExecutor::new(
            BlockExecutorFactory::evm_with_env(&self.config, self.db.clone(), env),
            self.config.context_for_block(&block).unwrap(),
            self.config.chain_spec(),
        );
        executor.apply_pre_execution_changes().unwrap();
        let chain_id = executor.evm().version().chain_id;

        let openings = events
            .deposits
            .iter()
            .filter_map(|deposit| {
                let L1Deposit::Symmetric(deposit) = deposit else {
                    return None;
                };
                let payload = SymmetricPayload {
                    c0: deposit.c0,
                    c1: deposit.c1,
                    tag: deposit.tag,
                };
                Some(symmetric_deposit::open([&DEPOSIT_KEY], chain_id, &payload))
            })
            .collect();
        let number = word(
            &self.db.cache.storage,
            ZONE_INBOX_ADDRESS,
            inbox_slots::PROCESSED_DEPOSIT_NUMBER,
        );
        let first_id = number.to::<u64>() + 1;
        let advance = advance_tempo_tx(
            &tempo,
            events
                .deposits
                .iter()
                .map(L1Deposit::to_abi_queued_deposit)
                .collect(),
            Vec::new(),
            openings,
            events
                .enabled_tokens
                .iter()
                .map(EnabledToken::to_abi)
                .collect(),
            chain_id,
        );
        executor.execute_transaction(advance).unwrap();
        let count = events.deposits.len();
        books.on_import(count, first_id, logs(&executor).unwrap());

        for Transaction { call, fee_token } in txs {
            let Some((caller, target, input)) = call.encode(books, *fee_token) else {
                continue;
            };
            let nonce = self.nonces.entry(caller).or_default();
            let gas_price = if fee_token.is_some() { GAS_PRICE } else { 0 };
            let tx = TempoTransaction {
                chain_id,
                nonce: *nonce,
                gas_limit: GAS_LIMIT,
                max_fee_per_gas: gas_price,
                max_priority_fee_per_gas: gas_price,
                fee_token: fee_token.map(|token| books.tokens[token]),
                calls: vec![tempo_primitives::transaction::Call {
                    to: target.into(),
                    value: U256::ZERO,
                    input: input.into(),
                }],
                ..Default::default()
            };
            let tx = TempoTxEnvelope::from(tx.into_signed(TempoSignature::default()));
            let hash = *tx.tx_hash();
            match executor.execute_transaction(Recovered::new_unchecked(tx, caller)) {
                Ok(_) => *nonce += 1,
                // The caller can't pay the fee in this token now.
                Err(err) if fee_token.is_some() && err.as_validation().is_some() => {
                    continue;
                }
                Err(err) => panic!("{err}"),
            }
            if let Some(logs) = logs(&executor) {
                call.record(books, logs, hash);
            }
            if let Some(token) = *fee_token {
                let logs = &executor.receipts().last().unwrap().logs;
                let fee = ITIP20::Transfer::decode_log(logs.last().unwrap()).unwrap();
                assert_eq!(fee.address, books.tokens[token]);
                assert_eq!((fee.from, fee.to), (caller, HOLDERS[0]));
                books.on_transfer(token, fee.from, fee.to, fee.amount.to());
            }
        }

        let withdrawals = books.finalized.back().unwrap();
        let finalize = IZoneOutbox::finalizeWithdrawalBatchCall {
            count: U256::from(withdrawals.len()),
            blockNumber: self.number,
            encryptedSenders: vec![Bytes::new(); withdrawals.len()],
        };
        executor
            .execute_transaction(system_tx(chain_id, ZONE_OUTBOX_ADDRESS, finalize))
            .unwrap();
        let output = executor.finish().unwrap();
        self.db.commit_source(&BundleSource(&output.state));

        let batch = Batch {
            tempo_block: tempo.inner.number,
            processed: first_id - 1 + count as u64,
            withdrawal_queue_hash: Withdrawal::queue_hash(withdrawals),
        };
        let hash = word(
            &self.db.cache.storage,
            ZONE_OUTBOX_ADDRESS,
            outbox_slots::WITHDRAWAL_QUEUE_HASH,
        );
        assert_eq!(batch.withdrawal_queue_hash, B256::from(hash));
        batch
    }

    pub(super) fn word(&self, account: Address, slot: U256) -> U256 {
        word(&self.db.cache.storage, account, slot)
    }

    /// What the ledger would pay the holders now, by asset, payout token and holder.
    pub(super) fn pending(
        &self,
        tokens: [Address; TOKENS],
    ) -> Vec<((usize, usize, Address), U256)> {
        let env = fee_free_env(TempoHardfork::T17);
        let mut evm = BlockExecutorFactory::evm_with_env(&self.config, self.db.clone(), env);
        StorageCtx::enter_evm(&mut evm, || {
            let ledger = ZoneIssuerActions::new();
            let mut pending = Vec::new();
            for (a, p) in (0..TOKENS).cartesian_product(0..TOKENS) {
                for holder in HOLDERS {
                    let amount = ledger.pending_distribution(tokens[a], tokens[p], holder)?;
                    pending.push(((a, p, holder), amount));
                }
            }
            tempo_precompiles::Result::Ok(pending)
        })
        .unwrap()
    }
}

/// The logs of the last transaction, unless it reverted.
fn logs<'a>(executor: &'a ZoneBlockExecutor<'_>) -> Option<&'a [Log]> {
    let receipt = executor.receipts().last().unwrap();
    receipt.success.then_some(&receipt.logs)
}

/// What a deposit to `recipient` carries.
pub(super) fn deposit_payload(recipient: Address) -> SymmetricPayload {
    let chain_id = fee_free_env(TempoHardfork::T17).version.chain_id;
    let code = symmetric_deposit::issue(
        &DEPOSIT_KEY,
        chain_id,
        recipient,
        B256::ZERO,
        &[3; 32],
        B256::ZERO,
    );
    SymmetricPayload {
        c0: code.c0,
        c1: code.c1,
        tag: code.tag,
    }
}

//! Tests of TIP-1126 over whole zone blocks: what a zone reads from Tempo about a token, and what
//! it keeps of an issuer's actions.

use crate::{
    ZoneBlockExecutor, ZoneEvm, advance_tempo_tx, system_tx,
    zone_evm::tests::{config, fee_free_env, transaction},
};
use alloy_consensus::{Header, Sealable as _, SignableTransaction, TxLegacy};
use alloy_primitives::{Address, B256, Bytes, Signature, U256, address};
use alloy_sol_types::{SolCall, SolValue};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, DynDatabase, InMemoryDB},
};
use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm};
use reth_execution_types::BundleSource;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::zones::{
    DepositType, Distribution, EnabledToken, ForcedWithdrawal, IZoneIssuerActions, IZoneOutbox,
    QueuedDeposit, SymmetricDeposit, SymmetricPayload, ZONE_ISSUER_ACTIONS_ADDRESS,
};
use tempo_precompiles::{
    TIP403_REGISTRY_ADDRESS,
    storage::StorageKey,
    tip20::{ITIP20, tip20_slots},
    tip403_registry::{ALLOW_ALL_POLICY_ID, tip403_registry_slots},
    zone_factory::ZonePortalStorage,
};
use tempo_primitives::TempoHeader;
use zone_precompiles::{
    ZONE_FEE_MANAGER_ADDRESS,
    symmetric_deposit::{self, SymmetricDepositKey},
    tempo_state::slots::TEMPO_BLOCK_HASH,
    test_utils::MockL1Reader,
    zone_fee_manager,
};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS};

const ALICE: Address = Address::repeat_byte(0xa1);
const COURT: Address = Address::repeat_byte(0xc0);
const STOCK: Address = address!("0x20C00000000000000000000000000000000000AA");
const USD: Address = address!("0x20C00000000000000000000000000000000000BB");
/// One token with 18 decimals.
const SHARE: u128 = 1_000_000_000_000_000_000;

/// A zone that imports one Tempo block with each block of its own.
struct Zone {
    db: InMemoryDB,
    l1: MockL1Reader,
    /// The last Tempo block it imported.
    tempo: TempoHeader,
}

/// What the portal passes to the zone with one Tempo block.
#[derive(Default)]
struct Import {
    enabled: Vec<EnabledToken>,
    /// Amount of [`STOCK`] that [`ALICE`] deposits before the entries of `queue`.
    deposit: u128,
    queue: Vec<QueuedDeposit>,
}

impl Zone {
    fn new() -> Self {
        let tempo = TempoHeader::default();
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
        db.insert_account_storage(
            &TEMPO_STATE_ADDRESS,
            &TEMPO_BLOCK_HASH,
            &tempo.hash_slow().into(),
        );
        db.insert_account_storage(
            &ZONE_FEE_MANAGER_ADDRESS,
            &zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
            &USD.into_word().into(),
        );
        Self {
            db,
            l1: MockL1Reader::default(),
            tempo,
        }
    }

    /// Sets what Tempo knows about `token` in the next block that the zone imports.
    fn set_on_tempo(&self, token: Address, values: &[(U256, U256)]) {
        for &(slot, value) in values {
            self.l1
                .insert(token, slot, self.tempo.inner.number + 1, value);
        }
    }

    /// Runs one block at `spec`: `advanceTempo` with `import`, the calls of `body` as transactions,
    /// and `finalizeWithdrawalBatch`. Returns what `body` returns.
    fn block<R>(
        &mut self,
        spec: TempoHardfork,
        import: Import,
        body: impl FnOnce(&mut ZoneEvm<'_>) -> R,
    ) -> R {
        let number = self.tempo.inner.number + 1;
        let tempo = TempoHeader {
            inner: Header {
                parent_hash: self.tempo.hash_slow(),
                number,
                ..Default::default()
            },
            ..Default::default()
        };
        for token in [STOCK, USD] {
            // Everybody may hold it: the policy, and the flag that it is set.
            self.l1.insert(
                TIP403_REGISTRY_ADDRESS,
                token.mapping_slot(tip403_registry_slots::TOKEN_TRANSFER_POLICIES),
                number,
                U256::from(ALLOW_ALL_POLICY_ID) | (U256::ONE << 64),
            );
        }

        let config = config(self.l1.clone());
        let mut env = fee_free_env(spec);
        env.block.number = U256::from(number);
        let block = Default::default();
        let mut executor = ZoneBlockExecutor::new(
            BlockExecutorFactory::evm_with_env(&config, self.db.clone(), env),
            config.context_for_block(&block).unwrap(),
            config.chain_spec(),
        );
        executor.apply_pre_execution_changes().unwrap();

        let chain_id = executor.evm().version().chain_id;
        let mut deposits = import.queue;
        let mut openings = Vec::new();
        if import.deposit != 0 {
            let key = SymmetricDepositKey {
                version: 1,
                aes_key: [1; 32],
                blind_key: [2; 32],
            };
            let code =
                symmetric_deposit::issue(&key, chain_id, ALICE, B256::ZERO, &[3; 32], B256::ZERO);
            let payload = SymmetricPayload {
                c0: code.c0,
                c1: code.c1,
                tag: code.tag,
            };
            openings.push(symmetric_deposit::open([&key], chain_id, &payload));
            let deposit = SymmetricDeposit {
                token: STOCK,
                sender: ALICE,
                amount: import.deposit,
                tempoRefundRecipient: ALICE,
                payload,
            };
            deposits.insert(0, entry(DepositType::SymmetricDeposit, deposit));
        }
        executor
            .execute_transaction(advance_tempo_tx(
                &tempo,
                deposits,
                Vec::new(),
                openings,
                import.enabled,
                chain_id,
            ))
            .unwrap();
        let seen = body(executor.evm_mut());

        let withdrawals = view(
            executor.evm_mut(),
            Address::ZERO,
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::pendingWithdrawalsCountCall {},
        );
        let finalize = IZoneOutbox::finalizeWithdrawalBatchCall {
            count: withdrawals,
            blockNumber: number,
            encryptedSenders: vec![Bytes::new(); withdrawals.to()],
        };
        executor
            .execute_transaction(system_tx(chain_id, ZONE_OUTBOX_ADDRESS, finalize))
            .unwrap();
        let output = executor.finish().unwrap();
        self.db.commit_source(&BundleSource(&output.state));
        self.tempo = tempo;
        seen
    }
}

fn entry(deposit_type: DepositType, deposit: impl SolValue) -> QueuedDeposit {
    QueuedDeposit {
        depositType: deposit_type,
        rejected: false,
        depositData: deposit.abi_encode().into(),
    }
}

fn enabled(token: Address, name: &str, symbol: &str, currency: &str) -> EnabledToken {
    EnabledToken {
        token,
        name: name.into(),
        symbol: symbol.into(),
        currency: currency.into(),
    }
}

/// The storage word of a string that fits into one.
fn short_string(text: &str) -> U256 {
    let mut word = B256::right_padding_from(text.as_bytes());
    word[31] = 2 * u8::try_from(text.len()).unwrap();
    word.into()
}

/// Sends `call` in a transaction of `caller` whose changes are dropped. Returns its answer and the
/// gas it used.
fn send<C: SolCall>(
    evm: &mut ZoneEvm<'_>,
    caller: Address,
    target: Address,
    call: C,
) -> (C::Return, u64) {
    let tx = TxLegacy {
        gas_limit: 10_000_000,
        to: target.into(),
        input: call.abi_encode().into(),
        ..Default::default()
    };
    let tx = transaction(caller, tx.into_signed(Signature::test_signature()));
    let result = evm.transact(&tx).unwrap().discard();
    assert!(result.status, "{result:?}");
    let answer = C::abi_decode_returns(&result.output).unwrap();
    (answer, result.tx_gas_used())
}

fn view<C: SolCall>(evm: &mut ZoneEvm<'_>, caller: Address, target: Address, call: C) -> C::Return {
    send(evm, caller, target, call).0
}

/// Name, symbol and decimals of `token` in the zone.
fn metadata(evm: &mut ZoneEvm<'_>, token: Address) -> (String, String, u8) {
    (
        view(evm, ALICE, token, ITIP20::nameCall {}),
        view(evm, ALICE, token, ITIP20::symbolCall {}),
        view(evm, ALICE, token, ITIP20::decimalsCall {}),
    )
}

fn shares(count: u128) -> U256 {
    U256::from(count * SHARE)
}

/// What [`ALICE`] has of [`STOCK`], what she has of [`USD`], and how much of it she can claim.
fn holdings(evm: &mut ZoneEvm<'_>) -> [U256; 3] {
    [
        view(evm, ALICE, STOCK, ITIP20::balanceOfCall { account: ALICE }),
        view(evm, ALICE, USD, ITIP20::balanceOfCall { account: ALICE }),
        view(
            evm,
            ALICE,
            ZONE_ISSUER_ACTIONS_ADDRESS,
            IZoneIssuerActions::pendingDistributionCall {
                asset: STOCK,
                payoutToken: USD,
                account: ALICE,
            },
        ),
    ]
}

/// A payout of `rate` base units of [`USD`] for each [`SHARE`] of [`STOCK`].
fn distribution(rate: u64, funding: u64) -> QueuedDeposit {
    entry(
        DepositType::Distribution,
        Distribution {
            asset: STOCK,
            payoutToken: USD,
            rate: U256::from(rate),
            funding: U256::from(funding),
            cancelAsset: false,
            refundRecipient: COURT,
        },
    )
}

/// The tokens have no account in the zone when `advanceTempo` starts, so whatever it reads of their
/// slots on Tempo is zero until it ends. Nothing that an issuer does may depend on such a slot.
#[test]
fn issuer_actions_apply_in_the_block_that_enables_the_token() {
    let bank = "First Bank Deposit, held for the customers of the bank";
    let mut zone = Zone::new();
    zone.set_on_tempo(
        STOCK,
        &[
            // The issuer renamed it after `enableToken`.
            (tip20_slots::NAME, short_string("Acme Group")),
            (tip20_slots::SYMBOL, short_string("ACMG")),
            (tip20_slots::DECIMALS, U256::from(18)),
            // A split that already applies.
            (tip20_slots::NEW_UI_MULTIPLIER, U256::from(2 * SHARE)),
        ],
    );
    zone.set_on_tempo(
        USD,
        &[
            (tip20_slots::NAME, U256::from(2 * bank.len() + 1)),
            (tip20_slots::SYMBOL, short_string("dUSD")),
        ],
    );
    // The forced withdrawal takes 30 shares and pays Alice what she had earned before.
    let expected = [shares(70), U256::from(25_000_000), U256::from(7_000_000)];

    let import = Import {
        enabled: vec![
            enabled(STOCK, "Acme Corp", "ACME", ""),
            enabled(USD, bank, "dUSD", "USD"),
        ],
        deposit: 100 * SHARE,
        queue: vec![
            distribution(250_000, 25_000_000),
            entry(
                DepositType::ForcedWithdrawal,
                ForcedWithdrawal {
                    asset: STOCK,
                    account: ALICE,
                    amount: shares(30),
                    to: COURT,
                },
            ),
            distribution(100_000, 7_000_000),
        ],
    };
    zone.block(TempoHardfork::T17, import, |evm| {
        assert_eq!(holdings(evm), expected);
        assert_eq!(
            metadata(evm, STOCK),
            ("Acme Group".into(), "ACMG".into(), 18)
        );
        assert_eq!(metadata(evm, USD), (bank.into(), "dUSD".into(), 6));
        assert_eq!(
            [
                view(evm, ALICE, STOCK, ITIP20::uiMultiplierCall {}),
                view(
                    evm,
                    ALICE,
                    STOCK,
                    ITIP20::balanceOfUICall { account: ALICE }
                ),
                view(evm, ALICE, STOCK, ITIP20::totalSupplyUICall {}),
                view(evm, ALICE, USD, ITIP20::uiMultiplierCall {}),
            ],
            [shares(2), shares(140), shares(140), shares(1)]
        );
    });

    // The zone keeps the ledger and no copy of the metadata.
    zone.set_on_tempo(STOCK, &[(tip20_slots::NAME, short_string("Acme"))]);
    zone.block(TempoHardfork::T17, Import::default(), |evm| {
        assert_eq!(holdings(evm), expected);
        assert_eq!(metadata(evm, STOCK), ("Acme".into(), String::new(), 6));
    });
}

#[test]
fn a_zone_reads_token_metadata_from_tempo_from_t17() {
    let name = "Acme Corp Common Stock, held by the custodian";
    let mut zone = Zone::new();
    let ledger = |zone: &mut Zone| zone.db.get_account(&ZONE_ISSUER_ACTIONS_ADDRESS).unwrap();
    let rename = |zone: &Zone| {
        zone.set_on_tempo(
            STOCK,
            &[
                (tip20_slots::NAME, short_string("Acme Group")),
                (tip20_slots::SYMBOL, short_string("ACMG")),
                (tip20_slots::DECIMALS, U256::from(18)),
            ],
        );
    };

    rename(&zone);
    let import = Import {
        enabled: vec![enabled(STOCK, name, "ACME", "")],
        ..Default::default()
    };
    let seen = zone.block(TempoHardfork::T16, import, |evm| metadata(evm, STOCK));
    assert_eq!(seen, (name.into(), "ACME".into(), 6));
    assert_eq!(ledger(&mut zone), None);

    rename(&zone);
    let seen = zone.block(TempoHardfork::T17, Import::default(), |evm| {
        metadata(evm, STOCK)
    });
    assert_eq!(seen, ("Acme Group".into(), "ACMG".into(), 18));
    // Without code the account would be empty, and EIP-161 would delete it with its storage.
    assert!(ledger(&mut zone).is_some_and(|info| !info.is_empty()));
}

/// A holder from before the fork was never settled, and the first block of the fork both creates the
/// ledger and fills it.
#[test]
fn holders_from_before_t17_are_paid() {
    let mut zone = Zone::new();
    let import = Import {
        enabled: vec![
            enabled(STOCK, "Acme Corp", "ACME", ""),
            enabled(USD, "First Bank Deposit", "dUSD", "USD"),
        ],
        deposit: 100 * SHARE,
        ..Default::default()
    };
    zone.block(TempoHardfork::T16, import, |_| ());

    let import = Import {
        queue: vec![distribution(250_000, 25_000_000)],
        ..Default::default()
    };
    let expected = [shares(100), U256::ZERO, U256::from(25_000_000)];
    for import in [import, Import::default()] {
        assert_eq!(zone.block(TempoHardfork::T17, import, holdings), expected);
    }
}

/// If a dividend arrives after a wallet estimated its withdrawal, the withdrawal settles the holder
/// and the outbox. With storage credits, those three new slots would cost 761,600 gas.
#[test]
fn a_payout_adds_little_gas_to_a_withdrawal() {
    let mut zone = Zone::new();
    let withdraw = |evm: &mut ZoneEvm<'_>| {
        let call = IZoneOutbox::requestWithdrawal_0Call {
            token: STOCK,
            to: ALICE,
            amount: SHARE,
            memo: B256::ZERO,
            gasLimit: 0,
            zoneFallbackRecipient: ALICE,
            data: Bytes::new(),
            revealTo: Bytes::new(),
        };
        send(evm, ALICE, ZONE_OUTBOX_ADDRESS, call).1
    };
    let portal = Address::ZERO;
    let enabled_on_portal = &ZonePortalStorage::new(portal).token_configs[STOCK].enabled;

    let import = Import {
        enabled: vec![
            enabled(STOCK, "Acme Corp", "ACME", ""),
            enabled(USD, "First Bank Deposit", "dUSD", "USD"),
        ],
        deposit: 100 * SHARE,
        ..Default::default()
    };
    zone.block(TempoHardfork::T17, import, |_| ());
    // Alice lets the outbox take her shares.
    zone.db.insert_account_storage(
        &STOCK,
        &ZONE_OUTBOX_ADDRESS.mapping_slot(ALICE.mapping_slot(tip20_slots::ALLOWANCES)),
        &U256::MAX,
    );

    let dividend = Import {
        queue: vec![distribution(250_000, 25_000_000)],
        ..Default::default()
    };
    let [before, after] = [Import::default(), dividend].map(|import| {
        zone.set_on_tempo(portal, &[(enabled_on_portal.slot(), U256::ONE)]);
        zone.block(TempoHardfork::T17, import, withdraw)
    });

    assert_eq!(after - before, 24_300);
}

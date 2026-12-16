//! Shared ZonePortal differential oracle for regression and coverage-guided tests.
//! Compare only observable execution and committed slots, not fork-specific gas charges.
use super::{TempoEvm, tests::configured_evm};
use alloy_primitives::{Address, B256, Bytes, U256, address, bytes, keccak256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, SolError, SolStruct, SolValue, eip712_domain, sol};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB, StateChangeSink, StateChangeSource, StorageChange, SystemTx},
};
use std::collections::BTreeMap;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        IZoneFactory, NO_PROOF_FALLBACK_VERIFIER, ZONE_FACTORY_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS,
        ZONE_VERIFIER_ADDRESS,
    },
    zones::{
        DepositPayload, T15_ZONE_PORTAL_RUNTIME, Withdrawal, ZoneDepositAddress,
        ZonePortal as IZonePortal,
    },
};
use tempo_precompiles::{
    PATH_USD_ADDRESS, STORAGE_CREDITS_ADDRESS,
    configurable_account::CONFIGURABLE_ACCOUNT_CODE,
    storage::{StorageCtx, StorageKey},
    storage_credits::StorageCredits,
    test_util::TIP20Setup,
    tip20::ITIP20,
    zone_factory::{portal_address, zone_portal_slots},
};
use tempo_primitives::{
    account::encode_config_commitment,
    transaction::{
        ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature,
        PrimitiveSignature, TempoSignature, configurable_account_digest,
    },
};

sol! {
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

pub(super) fn initialize_zone_factory(db: &mut InMemoryDB, owner: Address) {
    db.insert_account_info(
        &ZONE_FACTORY_ADDRESS,
        AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
    );
    let factory_config = tempo_contracts::zones::initial_zone_factory_config(owner);
    db.insert_account_storage(&ZONE_FACTORY_ADDRESS, &U256::ZERO, &factory_config);
}

pub(super) fn evm_with_zone(
    spec: TempoHardfork,
    runtime: Bytes,
    withdrawals: &[Withdrawal],
) -> (TempoEvm<'static>, Address, Address) {
    let owner = Address::repeat_byte(0x11);
    let admin = Address::repeat_byte(0x22);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &ZONE_PORTAL_IMPL_ADDRESS,
        AccountInfo::default().with_code(Bytecode::new_raw(runtime)),
    );
    db.insert_account_info(
        &STORAGE_CREDITS_ADDRESS,
        AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
    );
    let portal = portal_address(1);
    if !withdrawals.is_empty() {
        // Seed one settled batch. WithdrawalQueue packs head, tail and the slots mapping
        // in consecutive words; the two implementations must consume the same proof.
        let base = zone_portal_slots::WITHDRAWAL_QUEUE;
        db.insert_account_storage(&portal, &(base + U256::ONE), &U256::ONE);
        db.insert_account_storage(
            &portal,
            &U256::ZERO.mapping_slot(base + U256::from(2)),
            &Withdrawal::queue_hash(withdrawals).into(),
        );
    }
    initialize_zone_factory(&mut db, owner);
    let mut evm = configured_evm(spec, 0, false, db);
    StorageCtx::enter_evm(&mut evm, || {
        TIP20Setup::path_usd(admin)
            .with_issuer(admin)
            .with_mint(admin, U256::from(10_000_000))
            .with_mint(portal, U256::from(10_000_000))
            .apply()
    })
    .unwrap();

    let result = evm
        .system_call(
            SystemTx::new(
                ZONE_FACTORY_ADDRESS,
                IZoneFactory::createZoneCall {
                    params: IZoneFactory::CreateZoneParams {
                        initialToken: PATH_USD_ADDRESS,
                        accessMode: true,
                        gatewayMode: true,
                        allowedAccounts: vec![admin],
                        zoneGateways: vec![Address::repeat_byte(0x44)],
                        admin,
                        sequencers: vec![Address::repeat_byte(0x33)],
                        threshold: 1,
                        rpcUrl: "https://zone.example".to_string(),
                    },
                }
                .abi_encode()
                .into(),
            )
            .with_caller(owner),
        )
        .unwrap()
        .commit();
    assert!(result.status, "createZone failed: {result:?}");
    let created = IZoneFactory::createZoneCall::abi_decode_returns(&result.output).unwrap();
    (evm, created.portal, admin)
}

/// Ignore reads and no-op writes: Solidity and native code need not access the same
/// slots in the same order, but must commit identical changes, including TIP-20 balances.
#[derive(Default, Debug, PartialEq, Eq)]
struct PortalWrites(BTreeMap<(Address, U256), U256>);

impl StateChangeSink for PortalWrites {
    type Error = core::convert::Infallible;

    fn storage(&mut self, change: StorageChange) -> Result<(), Self::Error> {
        if change.original != change.current {
            // System calls do not settle refunds. Compare the portal's credit delta so
            // previous rotations cannot affect the comparison of later calls.
            let slot = (change.address, change.key);
            let value = if slot
                == (
                    STORAGE_CREDITS_ADDRESS,
                    StorageCredits::slot(portal_address(1)),
                ) {
                change.current.wrapping_sub(change.original)
            } else {
                change.current
            };
            self.0.insert(slot, value);
        }
        Ok(())
    }
}

/// Replay the same settled batch, deposit and action stream against both implementations.
pub(super) fn compare_portals(
    limit: u128,
    amount: u128,
    org: u64,
    memo: [u8; 32],
    nonce: u64,
    actions: impl IntoIterator<Item = (u8, u16, bool)>,
) {
    let token = PATH_USD_ADDRESS;
    let sequencer = Address::repeat_byte(0x33);
    let admin = Address::repeat_byte(0x22);
    let memo = B256::from(memo);
    let withdrawal = Withdrawal {
        token,
        to: admin,
        senderTag: B256::repeat_byte(0xab),
        senderOrg: org,
        amount,
        memo,
        gasLimit: 0,
        fallbackNonce: nonce,
        callbackData: Bytes::new(),
        encryptedSender: Bytes::new(),
    };
    let batch = std::slice::from_ref(&withdrawal);
    let (mut solidity, portal, _) =
        evm_with_zone(TempoHardfork::T15, T15_ZONE_PORTAL_RUNTIME, batch);
    let (mut native, _, _) = evm_with_zone(TempoHardfork::T16, T15_ZONE_PORTAL_RUNTIME, batch);
    let mut sequencer_count = 1;
    let mut compare = |target: Address, caller: Address, input: Vec<u8>| {
        let execute = |evm: &mut TempoEvm<'_>| {
            let tx = evm
                .system_call(SystemTx::new(target, input.clone().into()).with_caller(caller))
                .unwrap()
                .detach();
            let mut writes = PortalWrites::default();
            tx.pending_state.visit(&mut writes).unwrap();
            evm.commit_source(&tx.pending_state);
            (tx.result.status, tx.result.output, tx.result.logs, writes)
        };
        let expected = execute(&mut solidity);
        let mut actual = execute(&mut native);
        if expected.0
            && actual.0
            && target == portal
            && let Ok(rotation) = IZonePortal::setSequencerSetCall::abi_decode(&input)
        {
            // Solidity additionally clears the length and each overlapping index.
            let next = rotation.newSequencers.len();
            let extra = 1 + next.min(sequencer_count);
            let credits = (STORAGE_CREDITS_ADDRESS, StorageCredits::slot(portal));
            *actual.3.0.entry(credits).or_default() += U256::from(extra);
            sequencer_count = next;
        }
        assert_eq!(expected, actual, "calldata {input:02x?}");
        actual.0
    };
    let set_limit = |max, period| {
        IZonePortal::setWithdrawalLimitCall {
            token,
            maxAmount: max,
            period,
        }
        .abi_encode()
    };
    let drain = |n| {
        IZonePortal::processQueuedWithdrawalsCall {
            token,
            maxEntries: U256::from(n),
        }
        .abi_encode()
    };
    let transfer = |version, amount, has_memo| {
        let to = ZoneDepositAddress {
            zone_id: 1,
            version,
            ciphertext: [1; 6].into(),
        }
        .encode();
        if has_memo {
            ITIP20::transferWithMemoCall { to, amount, memo }.abi_encode()
        } else {
            ITIP20::transferCall { to, amount }.abi_encode()
        }
    };
    // Exercise both growth and shrinkage while retaining the first sequencer.
    let other = Address::repeat_byte(0x55);
    for new_sequencers in [vec![sequencer, other], vec![sequencer]] {
        assert!(compare(
            portal,
            admin,
            IZonePortal::setSequencerSetCall {
                newSequencers: new_sequencers,
                newThreshold: 1,
            }
            .abi_encode()
        ));
    }
    assert!(compare(portal, admin, set_limit(limit, 1)));
    assert!(compare(
        portal,
        sequencer,
        IZonePortal::processWithdrawalsCall {
            withdrawals: vec![withdrawal],
            remainingQueue: B256::ZERO
        }
        .abi_encode()
    ));
    assert!(compare(portal, admin, drain(1u64)));
    assert!(compare(
        token,
        admin,
        transfer(1, U256::from(1_000_000), true)
    ));
    // A generated array getter reverts with empty bytes, not Panic(0x32).
    assert!(!compare(
        portal,
        admin,
        IZonePortal::depositBucketsCall { index: U256::ONE }.abi_encode()
    ));
    for (action, n, flag) in actions {
        let caller = if flag { admin } else { sequencer };
        let input = match action {
            0 => set_limit(n.into(), u64::from(n % 5)),
            1 => drain(u64::from(n)),
            2 => IZonePortal::withdrawalLimitCall { token }.abi_encode(),
            3 => IZonePortal::queuedWithdrawalAtCall {
                token,
                index: U256::from(n % 2),
            }
            .abi_encode(),
            4 => IZonePortal::claimRefundCall { token }.abi_encode(),
            5 => IZonePortal::setIdentityConfigCall {
                registrar: sequencer,
                enforced: flag,
            }
            .abi_encode(),
            6 => IZonePortal::retireAddressVersionsBelowCall {
                minimumVersion: (n % 5) as u8,
            }
            .abi_encode(),
            7 => IZonePortal::depositBucketsCall {
                index: U256::from(n % 3),
            }
            .abi_encode(),
            8 => IZonePortal::queuedWithdrawalsCall { token }.abi_encode(),
            9 => IZonePortal::setAllowedAccountCall {
                account: admin,
                allowed: n % 2 == 0,
            }
            .abi_encode(),
            10 => set_limit(0, 0),
            11 => IZonePortal::setAccessModeCall {
                enforced: n % 2 == 0,
            }
            .abi_encode(),
            _ => {
                compare(token, admin, transfer((n % 4) as u8, U256::from(n), flag));
                continue;
            }
        };
        compare(portal, caller, input);
    }
    compare(portal, admin, set_limit(0, 0));
    compare(portal, admin, drain(2u64));
}

#[test]
fn native_zone_portal_uses_current_sequencer_owners() {
    let (mut evm, portal, admin) = evm_with_zone(TempoHardfork::T16, T15_ZONE_PORTAL_RUNTIME, &[]);
    let root = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42)).unwrap();
    let owner = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x43)).unwrap();
    let peer = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x45)).unwrap();
    let account = root.address();
    let relayer = Address::repeat_byte(0x33);
    let config = ConfigurableAccountConfig {
        salt: B256::ZERO,
        version: 1,
        threshold: 1,
        owners: vec![ConfigurableAccountOwner {
            owner: owner.address(),
            weight: 1,
        }],
    };
    let mut info = AccountInfo::default().with_code(Bytecode::new_raw(CONFIGURABLE_ACCOUNT_CODE));
    info.extension = encode_config_commitment(config.commitment().unwrap()).into();
    evm.overlay_db_mut().insert_account_info(&account, info);
    // Deterministic EIP-2935 anchor.
    evm.overlay_db_mut().insert_account_info(
        &address!("0000F90827F1C53a10cb7A02335B175320002935"),
        AccountInfo::default().with_code(Bytecode::new_raw(bytes!("602a60005260206000f3"))),
    );
    let set = IZonePortal::setSequencerSetCall {
        newSequencers: vec![relayer, account, peer.address()],
        newThreshold: 2,
    };
    assert!(
        evm.system_call(SystemTx::new(portal, set.abi_encode().into()).with_caller(admin))
            .unwrap()
            .commit()
            .status
    );
    let mut batch = IZonePortal::submitBatch_1Call {
        tempoBlockNumber: 0,
        recentTempoBlockNumber: 0,
        blockTransition: IZonePortal::BlockTransition {
            prevBlockHash: B256::ZERO,
            nextBlockHash: B256::repeat_byte(1),
        },
        depositQueueTransition: IZonePortal::DepositQueueTransition {
            prevProcessedHash: B256::ZERO,
            nextProcessedHash: B256::ZERO,
            prevDepositNumber: 0,
            nextDepositNumber: 0,
        },
        tokenEnablementTransition: IZonePortal::TokenEnablementTransition {
            prevProcessedTokenCount: 0,
            nextProcessedTokenCount: 1,
        },
        withdrawalQueueHash: B256::ZERO,
        verifierConfig: Bytes::from_static(NO_PROOF_FALLBACK_VERIFIER),
        proof: Bytes::new(),
        nextZoneHeight: U256::ONE,
        signatures: vec![],
    };
    let digest = SettlementAttestation {
        zoneId: 1,
        sequencerSetVersion: 1,
        zoneHeight: U256::ONE,
        withdrawalBatchIndex: U256::ONE,
        verifier: ZONE_VERIFIER_ADDRESS,
        tempoBlockNumber: 0,
        anchorBlockNumber: 0,
        anchorBlockHash: B256::from(U256::from(42)),
        blockTransitionHash: keccak256(batch.blockTransition.abi_encode()),
        depositQueueTransitionHash: keccak256(batch.depositQueueTransition.abi_encode()),
        tokenEnablementTransitionHash: keccak256(batch.tokenEnablementTransition.abi_encode()),
        withdrawalQueueHash: B256::ZERO,
        verifierConfigHash: keccak256(&batch.verifierConfig),
    }
    .eip712_signing_hash(&eip712_domain! {
        name: "ZonePortal",
        version: "1",
        chain_id: 1,
        verifying_contract: portal,
    });
    let sign = |config: ConfigurableAccountConfig| {
        let approval = owner
            .sign_hash_sync(&configurable_account_digest(
                digest,
                account,
                config.version,
            ))
            .unwrap();
        TempoSignature::ConfigurableAccount(
            ConfigurableAccountSignature::try_new(
                account,
                config,
                vec![PrimitiveSignature::Secp256k1(approval)],
            )
            .unwrap(),
        )
        .to_bytes()
    };
    let vote = sign(config.clone());
    let stale = sign(ConfigurableAccountConfig {
        version: 2,
        ..config
    });
    let primitive = Bytes::from(root.sign_hash_sync(&digest).unwrap().as_bytes());
    let peer_vote = Bytes::from(peer.sign_hash_sync(&digest).unwrap().as_bytes());
    let mut submit = |signatures| {
        batch.signatures = signatures;
        evm.system_call(SystemTx::new(portal, batch.abi_encode().into()).with_caller(relayer))
            .unwrap()
            .commit()
    };
    for invalid in [
        vec![peer_vote.clone(), primitive],
        vec![peer_vote.clone(), stale],
        vec![peer_vote.clone(), bytes!("05ff")],
        vec![vote.clone(), vote.clone()],
    ] {
        let rejected = submit(invalid);
        assert!(!rejected.status);
        assert_eq!(
            rejected.output,
            IZonePortal::InvalidQuorumCertificate {}.abi_encode()
        );
    }
    let accepted = submit(vec![peer_vote, vote]);
    assert!(accepted.status, "{accepted:?}");
}

#[test]
fn native_zone_portal_encrypted_deposit_forwarding_boundary() {
    for spec in [TempoHardfork::T15, TempoHardfork::T16] {
        let (mut evm, portal, admin) = evm_with_zone(spec, T15_ZONE_PORTAL_RUNTIME, &[]);
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42)).unwrap();
        let point = key.credential().verifying_key().to_encoded_point(true);
        let x = B256::from_slice(&point.as_bytes()[1..]);
        let parity = point.as_bytes()[0];
        let pop = key
            .sign_hash_sync(&keccak256(
                (portal, x, U256::from(parity)).abi_encode_params(),
            ))
            .unwrap();
        let register = IZonePortal::setSequencerEncryptionKeyCall {
            x,
            yParity: parity,
            popV: 27 + u8::from(pop.v()),
            popR: pop.r().into(),
            popS: pop.s().into(),
        };
        let approve = ITIP20::approveCall {
            spender: portal,
            amount: U256::from(1_000_000),
        };
        for (target, input) in [
            (portal, register.abi_encode()),
            (PATH_USD_ADDRESS, approve.abi_encode()),
        ] {
            assert!(
                evm.system_call(SystemTx::new(target, input.into()).with_caller(admin))
                    .unwrap()
                    .commit()
                    .status
            );
        }
        let deposit = IZonePortal::depositCall {
            token: PATH_USD_ADDRESS,
            amount: 1_000_000,
            keyIndex: U256::ZERO,
            encrypted: DepositPayload {
                ephemeralPubkeyX: x,
                ephemeralPubkeyYParity: parity,
                ciphertext: vec![0xab; 64].into(),
                nonce: Default::default(),
                tag: Default::default(),
            },
            tempoRefundRecipient: admin,
        };
        let mut run = |gas| {
            evm.system_call(
                SystemTx::new(portal, deposit.abi_encode().into())
                    .with_caller(admin)
                    .with_gas_limit(gas),
            )
            .unwrap()
            .commit()
        };
        let short = run(910_000);
        assert!(!short.status, "{spec:?}");
        assert_eq!(
            short.output,
            IZonePortal::DepositGasFloorNotMet {}.abi_encode(),
            "{spec:?}"
        );
        let funded = run(920_000);
        assert!(funded.status, "{spec:?}: {funded:?}");
    }
}

#[test]
fn native_zone_portal_transfer_forwarding_boundary() {
    let to = ZoneDepositAddress {
        zone_id: 1,
        version: 1,
        ciphertext: [1; 6].into(),
    }
    .encode();
    let transfer = ITIP20::transferWithMemoCall {
        to,
        amount: U256::from(1_000_000),
        memo: B256::repeat_byte(7),
    };
    for spec in [TempoHardfork::T15, TempoHardfork::T16] {
        let (mut evm, _, admin) = evm_with_zone(spec, T15_ZONE_PORTAL_RUNTIME, &[]);
        let mut run = |gas| {
            evm.system_call(
                SystemTx::new(PATH_USD_ADDRESS, transfer.abi_encode().into())
                    .with_caller(admin)
                    .with_gas_limit(gas),
            )
            .unwrap()
            .commit()
        };
        let short = run(950_000);
        assert!(!short.status, "{spec:?}");
        assert_eq!(
            short.output,
            IZonePortal::DepositGasFloorNotMet {}.abi_encode(),
            "{spec:?}"
        );
        let funded = run(1_100_000);
        assert!(funded.status, "{spec:?}: {funded:?}");
    }
}

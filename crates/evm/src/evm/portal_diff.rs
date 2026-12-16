//! Shared ZonePortal differential oracle for regression and coverage-guided tests.
//! Compare only observable execution and committed slots, not fork-specific gas charges.
use super::{TempoEvm, tests::configured_evm};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB, StateChangeSink, StateChangeSource, StorageChange, SystemTx},
};
use std::collections::BTreeMap;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{IZoneFactory, ZONE_FACTORY_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS},
    zones::{T15_ZONE_PORTAL_RUNTIME, Withdrawal, ZoneDepositAddress, ZonePortal as IZonePortal},
};
use tempo_precompiles::{
    PATH_USD_ADDRESS, STORAGE_CREDITS_ADDRESS,
    storage::{StorageCtx, StorageKey},
    test_util::TIP20Setup,
    tip20::ITIP20,
    zone_factory::{portal_address, zone_portal_slots},
};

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
            self.0.insert((change.address, change.key), change.current);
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
        let actual = execute(&mut native);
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

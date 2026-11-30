//! TIP-1183 recovery owners: recovery set rules, request, cancel and apply through the ABI.

use alloy::{
    primitives::{Address, B256, Bytes, U256, keccak256},
    sol_types::{SolCall, SolEvent, SolInterface},
};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use evm2::evm::{InMemoryDB, precompile::NoPrecompiles};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::{
    CONFIGURABLE_ACCOUNT_ADDRESS, ConfigurableAccountError,
    IConfigurableAccount::{self, ConfigurableAccountConfig, RecoveryOwner, RecoverySet},
};
use tempo_evm::{TempoEvmExt, build_tempo_evm};
use tempo_precompiles::{
    Precompile,
    configurable_account::{
        ConfigurableAccount, UpgradeEligibility, config,
        recovery::{
            MIN_RECOVERY_DELAY, apply_preimage, cancel_preimage, recovery_set_preimage,
            request_preimage,
        },
    },
    storage::{StorageCtx, hashmap::HashMapStorageProvider},
};
use tempo_primitives::{TempoBlockEnv, transaction::tt_signature::PrimitiveSignature};

mod common;

use common::{PrecompileOutput, PrecompileStatus, seed_commitment};

const CHAIN_ID: u64 = 1;
const DAY: u64 = 86_400;
const START: u64 = 1_000_000;

/// Device key (3) + guardian (2), threshold 5; recovery service (3, 2 days) and backup key
/// (3, 7 days) as recovery owners, cancel threshold 3.
struct Fixture {
    account: Address,
    device: PrivateKeySigner,
    guardian: PrivateKeySigner,
    recovery: PrivateKeySigner,
    backup: PrivateKeySigner,
    current: ConfigurableAccountConfig,
    set: RecoverySet,
}

fn signer() -> PrivateKeySigner {
    PrivateKeySigner::random()
}

fn sorted_owners(entries: &[(Address, u8)]) -> Vec<IConfigurableAccount::ConfigurableAccountOwner> {
    let mut owners: Vec<_> = entries
        .iter()
        .map(|&(owner, weight)| IConfigurableAccount::ConfigurableAccountOwner { owner, weight })
        .collect();
    owners.sort_by_key(|owner| owner.owner);
    owners
}

fn recovery_set(cancel_threshold: u8, entries: &[(Address, u8, u32)]) -> RecoverySet {
    let mut owners: Vec<_> = entries
        .iter()
        .map(|&(owner, weight, delay)| RecoveryOwner {
            owner,
            weight,
            delay,
        })
        .collect();
    owners.sort_by_key(|owner| owner.owner);
    RecoverySet {
        cancelThreshold: cancel_threshold,
        owners,
    }
}

fn sign(signer: &PrivateKeySigner, digest: B256) -> Bytes {
    PrimitiveSignature::Secp256k1(signer.sign_hash_sync(&digest).unwrap()).to_bytes()
}

/// Signs in ascending signer address order, as the precompile requires.
fn sign_all(signers: &[&PrivateKeySigner], digest: B256) -> Vec<Bytes> {
    let mut signers = signers.to_vec();
    signers.sort_by_key(|signer| signer.address());
    signers.iter().map(|signer| sign(signer, digest)).collect()
}

fn call(sender: Address, call: impl SolCall) -> PrecompileOutput {
    let before = StorageCtx.gas_used();
    let result = ConfigurableAccount::new().call(&call.abi_encode(), sender);
    PrecompileOutput::new(result, StorageCtx.gas_used() - before)
}

#[track_caller]
fn ok<C: SolCall>(output: PrecompileOutput) -> C::Return {
    assert_eq!(output.status, PrecompileStatus::Success, "{output:?}");
    C::abi_decode_returns(&output.bytes).unwrap()
}

#[track_caller]
fn reverts(output: PrecompileOutput, expected: ConfigurableAccountError) {
    assert_eq!(output.status, PrecompileStatus::Revert, "{expected:?}");
    assert_eq!(
        output.bytes,
        Bytes::from(expected.abi_encode()),
        "{expected:?}"
    );
}

fn seed_authority(account: Address) {
    ConfigurableAccount::new()
        .set_authority(account, account, UpgradeEligibility::HasAuthorizationList)
        .unwrap();
}

fn storage_at(spec: TempoHardfork) -> HashMapStorageProvider {
    let mut storage = HashMapStorageProvider::new_with_spec(CHAIN_ID, spec);
    storage.set_timestamp(U256::from(START));
    storage
}

impl Fixture {
    /// Registers the account and installs its recovery set.
    fn new(storage: &mut HashMapStorageProvider) -> Self {
        let (device, guardian, recovery, backup) = (signer(), signer(), signer(), signer());
        let owners = sorted_owners(&[(device.address(), 3), (guardian.address(), 2)]);
        let account = config(B256::ZERO, 0, 5, &owners).derive_account().unwrap();
        let current = ConfigurableAccountConfig {
            salt: B256::ZERO,
            version: 0,
            threshold: 5,
            owners: owners.clone(),
        };
        let set = recovery_set(
            3,
            &[
                (recovery.address(), 3, 2 * DAY as u32),
                (backup.address(), 3, 7 * DAY as u32),
            ],
        );
        StorageCtx::enter(storage, || {
            seed_commitment(
                account,
                config(B256::ZERO, 0, 5, &owners).commitment().unwrap(),
            );
            seed_authority(account);
            ok::<IConfigurableAccount::setRecoverySetCall>(call(
                account,
                IConfigurableAccount::setRecoverySetCall {
                    current: current.clone(),
                    recovery: set.clone(),
                },
            ));
        });
        Self {
            account,
            device,
            guardian,
            recovery,
            backup,
            current,
            set,
        }
    }

    /// The next configuration with only `key` as an owner, weight 4 and threshold 4.
    fn single_owner_next(
        &self,
        key: Address,
    ) -> (
        u8,
        Vec<IConfigurableAccount::ConfigurableAccountOwner>,
        B256,
    ) {
        let owners = sorted_owners(&[(key, 4)]);
        let target = config(self.current.salt, self.current.version + 1, 4, &owners)
            .commitment()
            .unwrap();
        (4, owners, target)
    }

    fn epoch(&self) -> u64 {
        ok::<IConfigurableAccount::getRecoverySetCall>(call(
            Address::ZERO,
            IConfigurableAccount::getRecoverySetCall {
                account: self.account,
            },
        ))
        .epoch
    }

    fn record(&self, owner: Address) -> IConfigurableAccount::getRecoveryRequestReturn {
        ok::<IConfigurableAccount::getRecoveryRequestCall>(call(
            Address::ZERO,
            IConfigurableAccount::getRecoveryRequestCall {
                account: self.account,
                owner,
            },
        ))
    }

    fn request_signature(&self, by: &PrivateKeySigner, target: B256) -> Bytes {
        let nonce = self.record(by.address()).nonce;
        let digest = keccak256(request_preimage(
            CHAIN_ID,
            self.account,
            by.address(),
            self.current.version,
            self.epoch(),
            nonce,
            target,
        ));
        sign(by, digest)
    }

    fn request_with(
        &self,
        by: &PrivateKeySigner,
        target: B256,
        signature: Bytes,
    ) -> PrecompileOutput {
        call(
            Address::repeat_byte(0x99),
            IConfigurableAccount::requestRecoveryCall {
                account: self.account,
                current: self.current.clone(),
                recovery: self.set.clone(),
                owner: by.address(),
                target,
                signature,
            },
        )
    }

    fn request(&self, by: &PrivateKeySigner, target: B256) -> PrecompileOutput {
        self.request_with(by, target, self.request_signature(by, target))
    }

    fn cancel_digest(&self, owner: Address) -> B256 {
        keccak256(cancel_preimage(
            CHAIN_ID,
            self.account,
            owner,
            self.current.version,
            self.epoch(),
            self.record(owner).nonce,
        ))
    }

    fn cancel(&self, owner: Address, sender: Address, approvals: Vec<Bytes>) -> PrecompileOutput {
        call(
            sender,
            IConfigurableAccount::cancelRecoveryCall {
                account: self.account,
                current: self.current.clone(),
                owner,
                approvals,
            },
        )
    }

    fn apply_digest(&self, target: B256) -> B256 {
        keccak256(apply_preimage(
            CHAIN_ID,
            self.account,
            self.current.version,
            self.epoch(),
            target,
        ))
    }

    fn apply(
        &self,
        owner: Address,
        threshold: u8,
        owners: &[IConfigurableAccount::ConfigurableAccountOwner],
        approvals: Vec<Bytes>,
    ) -> PrecompileOutput {
        call(
            Address::repeat_byte(0x99),
            IConfigurableAccount::applyRecoveryCall {
                account: self.account,
                current: self.current.clone(),
                recovery: self.set.clone(),
                owner,
                threshold,
                owners: owners.to_vec(),
                approvals,
            },
        )
    }

    fn commitment(&self) -> B256 {
        ok::<IConfigurableAccount::getConfigCommitmentCall>(call(
            Address::ZERO,
            IConfigurableAccount::getConfigCommitmentCall {
                account: self.account,
            },
        ))
    }
}

#[test]
fn recovery_selectors_are_unknown_before_t16() {
    let mut storage = storage_at(TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        let output = call(
            Address::ZERO,
            IConfigurableAccount::getRecoverySetCall {
                account: Address::repeat_byte(1),
            },
        );
        assert!(output.is_revert(), "{output:?}");
        assert_ne!(
            output.bytes,
            Bytes::from(
                IConfigurableAccount::getRecoverySetCall {
                    account: Address::ZERO
                }
                .abi_encode()
            ),
        );
    });
}

#[test]
fn set_recovery_set_enforces_its_rules() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    StorageCtx::enter(&mut storage, || {
        let device = fixture.device.address();
        let other = signer().address();
        let set = |sender: Address, recovery: RecoverySet| {
            call(
                sender,
                IConfigurableAccount::setRecoverySetCall {
                    current: fixture.current.clone(),
                    recovery,
                },
            )
        };
        let day = MIN_RECOVERY_DELAY;

        // Only the account of the outer quorum.
        reverts(
            set(other, recovery_set(3, &[(other, 1, day)])),
            ConfigurableAccountError::unauthorized_configurable_account_caller(),
        );
        seed_authority(fixture.account);
        for invalid in [
            recovery_set(3, &[(other, 5, day)]), // weight reaches the threshold
            recovery_set(3, &[(other, 0, day)]), // zero weight
            recovery_set(3, &[(other, 1, day - 1)]), // delay below one day
            recovery_set(3, &[(other, 1, 31_536_001)]), // delay above 365 days
            recovery_set(3, &[(device, 1, day)]), // already an owner
            recovery_set(3, &[(fixture.account, 1, day)]), // the account itself
            recovery_set(3, &[(Address::ZERO, 1, day)]),
            recovery_set(0, &[(other, 1, day)]), // no cancel threshold
            recovery_set(6, &[(other, 1, day)]), // owners can't reach the cancel threshold
            recovery_set(1, &[]),                // empty set with a cancel threshold
            RecoverySet {
                cancelThreshold: 3,
                owners: vec![
                    RecoveryOwner {
                        owner: Address::repeat_byte(2),
                        weight: 1,
                        delay: day,
                    },
                    RecoveryOwner {
                        owner: Address::repeat_byte(1),
                        weight: 1,
                        delay: day,
                    },
                ],
            },
        ] {
            reverts(
                set(fixture.account, invalid),
                ConfigurableAccountError::invalid_recovery_set(),
            );
        }
        assert_eq!(fixture.epoch(), 1);

        // Clearing stores a zero commitment and still bumps the epoch.
        ok::<IConfigurableAccount::setRecoverySetCall>(set(fixture.account, recovery_set(0, &[])));
        let params = ok::<IConfigurableAccount::getRecoverySetCall>(call(
            Address::ZERO,
            IConfigurableAccount::getRecoverySetCall {
                account: fixture.account,
            },
        ));
        assert_eq!(params.commitment, B256::ZERO);
        assert_eq!(
            (params.cancelThreshold, params.maxWeight, params.epoch),
            (0, 0, 2)
        );
    });

    let expected = IConfigurableAccount::RecoverySetUpdated {
        account: fixture.account,
        epoch: 1,
        commitment: keccak256(recovery_set_preimage(&fixture.set)),
        cancelThreshold: 3,
        owners: fixture.set.owners.clone(),
    }
    .encode_log_data();
    assert_eq!(
        storage.get_events(CONFIGURABLE_ACCOUNT_ADDRESS)[0],
        expected
    );
}

#[test]
fn guardian_escape_waits_for_the_delay_and_installs_only_the_target() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    let (threshold, owners, target) = fixture.single_owner_next(fixture.device.address());

    StorageCtx::enter(&mut storage, || {
        let activates_at = ok::<IConfigurableAccount::requestRecoveryCall>(
            fixture.request(&fixture.recovery, target),
        );
        assert_eq!(activates_at, START + 2 * DAY);
        // One live request per recovery owner.
        reverts(
            fixture.request(&fixture.recovery, target),
            ConfigurableAccountError::recovery_exists(),
        );
        let approvals = sign_all(&[&fixture.device], fixture.apply_digest(target));
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, approvals),
            ConfigurableAccountError::recovery_not_ready(),
        );
    });

    storage.set_timestamp(U256::from(START + 2 * DAY - 1));
    StorageCtx::enter(&mut storage, || {
        let approvals = sign_all(&[&fixture.device], fixture.apply_digest(target));
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, approvals),
            ConfigurableAccountError::recovery_not_ready(),
        );
    });

    storage.set_timestamp(U256::from(START + 2 * DAY));
    StorageCtx::enter(&mut storage, || {
        let approvals = sign_all(&[&fixture.device], fixture.apply_digest(target));
        // A different configuration than the announced one.
        let other = sorted_owners(&[(signer().address(), 4)]);
        reverts(
            fixture.apply(
                fixture.recovery.address(),
                threshold,
                &other,
                approvals.clone(),
            ),
            ConfigurableAccountError::recovery_target_mismatch(),
        );
        // The recovery owner alone (3) is below the threshold (5).
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, vec![]),
            ConfigurableAccountError::recovery_weight_below_threshold(),
        );
        // The recovery owner can't count twice.
        reverts(
            fixture.apply(
                fixture.recovery.address(),
                threshold,
                &owners,
                sign_all(&[&fixture.recovery], fixture.apply_digest(target)),
            ),
            ConfigurableAccountError::invalid_recovery_approval(),
        );

        ok::<IConfigurableAccount::applyRecoveryCall>(fixture.apply(
            fixture.recovery.address(),
            threshold,
            &owners,
            approvals.clone(),
        ));
        assert_eq!(fixture.commitment(), target);

        // The old configuration is stale, so the apply can't be replayed.
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, approvals),
            ConfigurableAccountError::invalid_config(),
        );
    });

    let events = storage.get_events(CONFIGURABLE_ACCOUNT_ADDRESS);
    let n = events.len();
    assert_eq!(
        events[n - 2],
        IConfigurableAccount::ConfigurableAccountConfigUpdated {
            account: fixture.account,
            salt: B256::ZERO,
            version: 1,
            threshold,
            owners: owners.clone(),
        }
        .encode_log_data()
    );
    assert_eq!(
        events[n - 1],
        IConfigurableAccount::RecoveryApplied {
            account: fixture.account,
            owner: fixture.recovery.address(),
            target,
            version: 1,
        }
        .encode_log_data()
    );
}

#[test]
fn lost_device_recovers_with_the_guardian() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    let new_device = signer().address();
    let owners = sorted_owners(&[(new_device, 3), (fixture.guardian.address(), 2)]);
    let target = config(B256::ZERO, 1, 5, &owners).commitment().unwrap();

    StorageCtx::enter(&mut storage, || {
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
    });
    storage.set_timestamp(U256::from(START + 2 * DAY));
    StorageCtx::enter(&mut storage, || {
        let approvals = sign_all(&[&fixture.guardian], fixture.apply_digest(target));
        ok::<IConfigurableAccount::applyRecoveryCall>(fixture.apply(
            fixture.recovery.address(),
            5,
            &owners,
            approvals,
        ));
        assert_eq!(fixture.commitment(), target);
    });
}

#[test]
fn owners_cancel_and_old_signatures_do_not_replay() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    let (_, _, target) = fixture.single_owner_next(signer().address());

    StorageCtx::enter(&mut storage, || {
        let signature = fixture.request_signature(&fixture.recovery, target);
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request_with(
            &fixture.recovery,
            target,
            signature.clone(),
        ));
        let owner = fixture.recovery.address();
        let digest = fixture.cancel_digest(owner);

        // The guardian (2) is below the cancel threshold (3).
        reverts(
            fixture.cancel(owner, Address::ZERO, sign_all(&[&fixture.guardian], digest)),
            ConfigurableAccountError::invalid_recovery_approval(),
        );
        // Recovery owners can't cancel.
        reverts(
            fixture.cancel(owner, Address::ZERO, sign_all(&[&fixture.backup], digest)),
            ConfigurableAccountError::invalid_recovery_approval(),
        );
        // A direct cancel needs the account's own quorum.
        reverts(
            fixture.cancel(owner, Address::repeat_byte(0x42), vec![]),
            ConfigurableAccountError::unauthorized_configurable_account_caller(),
        );
        // The device key alone (3) cancels.
        ok::<IConfigurableAccount::cancelRecoveryCall>(fixture.cancel(
            owner,
            Address::ZERO,
            sign_all(&[&fixture.device], digest),
        ));
        reverts(
            fixture.cancel(owner, Address::ZERO, sign_all(&[&fixture.device], digest)),
            ConfigurableAccountError::no_recovery(),
        );
        // The cancelled request's signature doesn't start a new one.
        reverts(
            fixture.request_with(&fixture.recovery, target, signature),
            ConfigurableAccountError::invalid_recovery_signature(),
        );

        // A fresh request, cancelled directly by the account.
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
        seed_authority(fixture.account);
        ok::<IConfigurableAccount::cancelRecoveryCall>(fixture.cancel(
            owner,
            fixture.account,
            vec![],
        ));
        assert_eq!(fixture.record(owner).activatesAt, 0);
        assert_eq!(fixture.record(owner).nonce, 4);
    });
}

#[test]
fn request_rejects_bad_inputs() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    let (_, _, target) = fixture.single_owner_next(signer().address());
    StorageCtx::enter(&mut storage, || {
        let stranger = signer();
        reverts(
            fixture.request(&stranger, target),
            ConfigurableAccountError::not_recovery_owner(),
        );
        reverts(
            fixture.request(&fixture.recovery, B256::ZERO),
            ConfigurableAccountError::invalid_recovery_target(),
        );
        // Signed by someone else.
        let wrong = fixture.request_signature(&fixture.backup, target);
        reverts(
            fixture.request_with(&fixture.recovery, target, wrong),
            ConfigurableAccountError::invalid_recovery_signature(),
        );
        reverts(
            fixture.request_with(&fixture.recovery, target, Bytes::from_static(&[1, 2, 3])),
            ConfigurableAccountError::invalid_recovery_signature(),
        );
        // A recovery set that isn't the stored one.
        let mut forged = fixture.set.clone();
        forged.owners[0].delay = MIN_RECOVERY_DELAY;
        reverts(
            call(
                Address::ZERO,
                IConfigurableAccount::requestRecoveryCall {
                    account: fixture.account,
                    current: fixture.current.clone(),
                    recovery: forged,
                    owner: fixture.recovery.address(),
                    target,
                    signature: fixture.request_signature(&fixture.recovery, target),
                },
            ),
            ConfigurableAccountError::recovery_not_configured(),
        );
    });
}

#[test]
fn a_second_recovery_owner_joins_only_once_its_own_request_is_ready() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    let (threshold, owners, target) = fixture.single_owner_next(signer().address());

    StorageCtx::enter(&mut storage, || {
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.backup, target));
    });
    storage.set_timestamp(U256::from(START + 2 * DAY));
    StorageCtx::enter(&mut storage, || {
        // The backup key's 7-day delay hasn't passed.
        let approvals = sign_all(&[&fixture.backup], fixture.apply_digest(target));
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, approvals),
            ConfigurableAccountError::invalid_recovery_approval(),
        );
    });
    storage.set_timestamp(U256::from(START + 7 * DAY));
    StorageCtx::enter(&mut storage, || {
        let approvals = sign_all(&[&fixture.backup], fixture.apply_digest(target));
        ok::<IConfigurableAccount::applyRecoveryCall>(fixture.apply(
            fixture.recovery.address(),
            threshold,
            &owners,
            approvals,
        ));
        assert_eq!(fixture.commitment(), target);
    });
}

#[test]
fn a_recovery_owner_without_a_matching_request_cannot_join() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    let (threshold, owners, target) = fixture.single_owner_next(signer().address());
    let (_, _, other_target) = fixture.single_owner_next(signer().address());

    StorageCtx::enter(&mut storage, || {
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
        ok::<IConfigurableAccount::requestRecoveryCall>(
            fixture.request(&fixture.backup, other_target),
        );
    });
    storage.set_timestamp(U256::from(START + 7 * DAY));
    StorageCtx::enter(&mut storage, || {
        let approvals = sign_all(&[&fixture.backup], fixture.apply_digest(target));
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, approvals),
            ConfigurableAccountError::invalid_recovery_approval(),
        );
    });
}

#[test]
fn recovery_set_and_owner_updates_end_live_requests() {
    let mut storage = storage_at(TempoHardfork::T16);
    let mut fixture = Fixture::new(&mut storage);
    let (threshold, owners, target) = fixture.single_owner_next(fixture.device.address());

    StorageCtx::enter(&mut storage, || {
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
        // Re-installing the same set bumps the epoch.
        seed_authority(fixture.account);
        ok::<IConfigurableAccount::setRecoverySetCall>(call(
            fixture.account,
            IConfigurableAccount::setRecoverySetCall {
                current: fixture.current.clone(),
                recovery: fixture.set.clone(),
            },
        ));
    });
    storage.set_timestamp(U256::from(START + 2 * DAY));
    StorageCtx::enter(&mut storage, || {
        let approvals = sign_all(&[&fixture.device], fixture.apply_digest(target));
        reverts(
            fixture.apply(fixture.recovery.address(), threshold, &owners, approvals),
            ConfigurableAccountError::no_recovery(),
        );

        // A new request, then an owner update, also ends it.
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
        seed_authority(fixture.account);
        ok::<IConfigurableAccount::updateConfigCall>(call(
            fixture.account,
            IConfigurableAccount::updateConfigCall {
                current: fixture.current.clone(),
                threshold: fixture.current.threshold,
                owners: fixture.current.owners.clone(),
            },
        ));
    });
    fixture.current.version = 1;
    StorageCtx::enter(&mut storage, || {
        let record = fixture.record(fixture.recovery.address());
        assert_eq!(record.version, 0);
        // Under version 1 the recovery owner may request again.
        let (_, _, target) = fixture.single_owner_next(fixture.device.address());
        ok::<IConfigurableAccount::requestRecoveryCall>(fixture.request(&fixture.recovery, target));
    });
}

#[test]
fn update_config_keeps_the_recovery_constraints() {
    let mut storage = storage_at(TempoHardfork::T16);
    let fixture = Fixture::new(&mut storage);
    StorageCtx::enter(&mut storage, || {
        seed_authority(fixture.account);
        let update =
            |threshold: u8, owners: Vec<IConfigurableAccount::ConfigurableAccountOwner>| {
                call(
                    fixture.account,
                    IConfigurableAccount::updateConfigCall {
                        current: fixture.current.clone(),
                        threshold,
                        owners,
                    },
                )
            };
        // A threshold a recovery owner (3) reaches alone.
        reverts(
            update(3, fixture.current.owners.clone()),
            ConfigurableAccountError::recovery_constraint_violated(),
        );
        // Owners that can no longer reach the cancel threshold (3).
        reverts(
            update(2, sorted_owners(&[(fixture.device.address(), 2)])),
            ConfigurableAccountError::recovery_constraint_violated(),
        );
        ok::<IConfigurableAccount::updateConfigCall>(update(
            4,
            sorted_owners(&[(fixture.device.address(), 4)]),
        ));
    });
}

#[test]
fn update_config_reads_no_recovery_state_before_t16() {
    // The same update charges the same gas at T15 as at T14, and one more storage read at T16.
    let gas = |spec: TempoHardfork| {
        let mut evm = build_tempo_evm(
            spec,
            CHAIN_ID,
            TempoBlockEnv::default(),
            InMemoryDB::default(),
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        );
        StorageCtx::enter_evm(&mut evm, || {
            let owner = signer().address();
            let owners = sorted_owners(&[(owner, 1)]);
            let account = config(B256::ZERO, 0, 1, &owners).derive_account().unwrap();
            seed_commitment(
                account,
                config(B256::ZERO, 0, 1, &owners).commitment().unwrap(),
            );
            seed_authority(account);
            let output = call(
                account,
                IConfigurableAccount::updateConfigCall {
                    current: ConfigurableAccountConfig {
                        salt: B256::ZERO,
                        version: 0,
                        threshold: 1,
                        owners: owners.clone(),
                    },
                    threshold: 1,
                    owners,
                },
            );
            assert_eq!(output.status, PrecompileStatus::Success);
            output.gas_used
        })
    };
    assert_eq!(gas(TempoHardfork::T14), gas(TempoHardfork::T15));
    assert!(gas(TempoHardfork::T16) > gas(TempoHardfork::T15));
}

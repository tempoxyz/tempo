use super::*;

use alloy_primitives::{B256, Bytes, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolError, SolEvent, SolInterface, SolValue};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::UnknownFunctionSelector,
    zones::{
        DEPOSITS_PER_BUCKET, DepositBounceBackRequested, DepositFailed, LegacyDepositFailed,
        LegacyWithdrawalBounceBackPending, LegacyWithdrawalBounceBackProcessed,
        MAX_UNPROCESSED_TOKEN_ENABLEMENTS, WithdrawalBounceBackPending,
        WithdrawalBounceBackProcessed,
    },
};
use tempo_precompiles::{
    PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, TIP403_REGISTRY_ADDRESS,
    storage::{ContractStorage, Handler, StorageCtx},
    test_util::{TIP20Setup, TIP403Setup},
    tip20::{self, ITIP20, TIP20Token},
    tip403_registry::{ALLOW_ALL_POLICY_ID, ITIP403Registry, REJECT_ALL_POLICY_ID, TIP403Registry},
    zone_factory::portal::{self, PortalDepositBucket, ZonePortalStorage},
};
use test_case::test_case;
use zone_primitives::constants::ZONE_OUTBOX_ADDRESS;

use crate::test_utils::{
    EncryptedDepositFixture, MockL1Reader, PrecompileResult, ZoneEnv, ZoneSpec, build_plaintext,
    call_precompile, compressed_x_and_parity, encrypt_plaintext,
};

const PORTAL: Address = Address::repeat_byte(0x42);
const SEQUENCER: Address = Address::with_last_byte(0xa1);
const ALICE: Address = Address::with_last_byte(0xa2);
const BOB: Address = Address::with_last_byte(0xb0);
/// Decryption data whose shared secret is not a curve point, so its proof never verifies.
const INVALID_DECRYPTION: DecryptionData = DecryptionData {
    sharedSecret: B256::ZERO,
    sharedSecretYParity: 2,
    cpProof: tempo_contracts::zones::ChaumPedersenProof {
        s: B256::ZERO,
        c: B256::ZERO,
    },
};

fn spec() -> ZoneSpec {
    ZoneSpec {
        portal: PORTAL,
        sequencer: SEQUENCER,
        tokens: vec![path_usd()],
        ..Default::default()
    }
}

fn path_usd() -> TIP20Setup {
    TIP20Setup::path_usd(ALICE)
        .with_issuer(ALICE)
        .with_issuer(ZONE_INBOX_ADDRESS)
        .with_issuer(ZONE_OUTBOX_ADDRESS)
}

/// `advanceTempo` calldata without deposits, decryptions or token enablements.
fn empty_advance(env: &ZoneEnv) -> Vec<u8> {
    IZoneInbox::advanceTempo_0Call {
        header: alloy_rlp::encode(&env.child_header).into(),
        deposits: Vec::new(),
        decryptions: Vec::new(),
        enabledTokens: Vec::new(),
    }
    .abi_encode()
}

fn assert_single_bounce_back(env: &mut ZoneEnv, amount: u128, recipient: Address) {
    let pending = env.pending_withdrawals();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].token, PATH_USD_ADDRESS);
    assert_eq!(pending[0].amount, amount);
    assert_eq!(pending[0].to, recipient);
}

/// The portal's deposit queue head: the `depositHash` of the last queued entry.
fn deposit_queue_head(env: &ZoneEnv) -> B256 {
    env.l1
        .with_storage(env.child_header.inner.number, || {
            ZonePortalStorage::new(env.l1_state.portal())
                .current_deposit_queue_hash
                .read()
        })
        .expect("mock L1 storage reads")
}

/// Asserts the single pending bounce-back carries `deposit_hash` and that
/// `DepositBounceBackRequested` announced it, or that neither happened when it is `None`.
fn assert_bounce_back_deposit_hash(env: &mut ZoneEnv, deposit_hash: Option<B256>) {
    let pending = env.pending_withdrawals();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].txHash, deposit_hash.unwrap_or_default());
    let requested = env
        .ctx
        .logs()
        .iter()
        .filter_map(|log| DepositBounceBackRequested::decode_log(log).ok())
        .map(|log| log.data.depositHash)
        .collect::<Vec<_>>();
    assert_eq!(requested, Vec::from_iter(deposit_hash));
}

fn maximum_metadata_token(index: u16) -> EnabledToken {
    let mut token = [0u8; 20];
    token[0] = 0x20;
    token[1] = 0xc0;
    token[18..].copy_from_slice(&index.to_be_bytes());
    EnabledToken {
        token: Address::from(token),
        name: "n".repeat(31),
        symbol: "s".repeat(31),
        currency: "c".repeat(31),
    }
}

fn failed_deposit_gas(
    hardfork: TempoHardfork,
    deposits: usize,
    token_enablements: usize,
) -> eyre::Result<u64> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    let enabled_tokens = (1..=token_enablements)
        .map(|index| maximum_metadata_token(index as u16))
        .collect::<Vec<_>>();
    for enabled in &enabled_tokens {
        env.queue_token_enablement(enabled);
    }
    env.with_storage(|| -> eyre::Result<()> {
        TIP20Token::from_address(PATH_USD_ADDRESS)?.change_transfer_policy_id(
            ALICE,
            ITIP20::changeTransferPolicyIdCall {
                newPolicyId: REJECT_ALL_POLICY_ID,
            },
        )?;
        let anchored_policy = U256::from(7) | (U256::ONE << 64);
        for enabled in &enabled_tokens {
            let binding_slot =
                TIP403Registry::new().token_transfer_policies[enabled.token].base_slot();
            StorageCtx.sstore(TIP403_REGISTRY_ADDRESS, binding_slot, anchored_policy)?;
        }
        Ok(())
    })?;

    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let (deposit, decryption) = encrypted_deposit(&fixture, BOB, 1);
    let queued_deposits = (0..deposits)
        .map(|_| env.queue_deposit(DepositType::Deposit, deposit.clone()))
        .collect();

    let output = env.advance_tempo(queued_deposits, vec![decryption; deposits], enabled_tokens)?;
    assert!(output.is_success(), "deposit block failed: {output:?}");
    Ok(output.gas_used)
}

/// Seeds the fixture's sequencer key on the portal at the child block and returns its `x` slot.
fn seed_encryption_key(env: &ZoneEnv, fixture: &EncryptedDepositFixture) -> U256 {
    let (sequencer_x, sequencer_y_parity) = compressed_x_and_parity(&fixture.seq_pub);
    let base: U256 = keccak256(B256::from(portal::slots::ENCRYPTION_KEYS)).into();
    let slot_x = base + fixture.key_index * U256::from(2);
    let block = env.child_header.inner.number;
    env.l1.insert(PORTAL, slot_x, block, sequencer_x.into());
    env.l1.insert(
        PORTAL,
        slot_x + U256::ONE,
        block,
        U256::from(sequencer_y_parity),
    );
    slot_x
}

/// A pathUSD deposit of `amount` from ALICE to `to`, encrypted to the fixture's sequencer key,
/// with the decryption data that proves it.
fn encrypted_deposit(
    fixture: &EncryptedDepositFixture,
    to: Address,
    amount: u128,
) -> (Deposit, DecryptionData) {
    let decrypted = fixture.decrypt().expect("fixture decrypts");
    let info = crate::ecies::hkdf_info(&PORTAL, &fixture.key_index, &fixture.eph_pub_x, &ALICE);
    let key = crate::ecies::hkdf_sha256(&decrypted.proof.shared_secret.0, b"ecies-aes-key", &info);
    let plaintext = build_plaintext(&to, &fixture.memo);
    let (ciphertext, nonce, tag) = encrypt_plaintext(&key, &plaintext);
    let deposit = Deposit {
        token: PATH_USD_ADDRESS,
        sender: ALICE,
        amount,
        tempoRefundRecipient: ALICE,
        keyIndex: fixture.key_index,
        encrypted: tempo_contracts::zones::DepositPayload {
            ephemeralPubkeyX: fixture.eph_pub_x,
            ephemeralPubkeyYParity: fixture.eph_pub_y_parity,
            ciphertext: ciphertext.into(),
            nonce: nonce.into(),
            tag: tag.into(),
        },
    };
    let decryption = DecryptionData {
        sharedSecret: decrypted.proof.shared_secret,
        sharedSecretYParity: decrypted.proof.shared_secret_y_parity,
        cpProof: decrypted.proof.cp_proof,
    };
    (deposit, decryption)
}

#[test_case(TempoHardfork::T13)]
#[test_case(TempoHardfork::T15)]
#[test_case(TempoHardfork::T16)]
fn max_portal_deposit_block_fits_system_gas_budget(hardfork: TempoHardfork) -> eyre::Result<()> {
    const BUFFERED_GAS_LIMIT: u64 = 200_000_000;

    for deposits in [640, DEPOSITS_PER_BUCKET] {
        let should_fit = deposits <= DEPOSITS_PER_BUCKET;
        let gas_used = failed_deposit_gas(hardfork, deposits, 0)?;
        eprintln!("{hardfork:?} {deposits} portal deposit block: {gas_used} gas");
        assert_eq!(
            gas_used <= BUFFERED_GAS_LIMIT,
            should_fit,
            "{deposits} deposit block used {gas_used} gas"
        );
    }
    Ok(())
}

#[test_case(TempoHardfork::T13)]
#[test_case(TempoHardfork::T15)]
#[test_case(TempoHardfork::T16)]
fn max_portal_deposit_and_token_block_fits_system_gas_budget(
    hardfork: TempoHardfork,
) -> eyre::Result<()> {
    const COMBINED_BUFFERED_GAS_LIMIT: u64 = 225_000_000;

    let gas_used = failed_deposit_gas(
        hardfork,
        DEPOSITS_PER_BUCKET,
        MAX_UNPROCESSED_TOKEN_ENABLEMENTS,
    )?;
    eprintln!("{hardfork:?} max portal deposit and token block: {gas_used} gas");
    assert!(
        gas_used <= COMBINED_BUFFERED_GAS_LIMIT,
        "max portal deposit and token block used {gas_used} gas"
    );
    Ok(())
}

/// A full block of virtual deposits that each resolve, then fail the mint and refund, fits the
/// system transaction budget.
#[test_case(TempoHardfork::T15)]
#[test_case(TempoHardfork::T16)]
fn max_virtual_deposit_block_fits_system_gas_budget(hardfork: TempoHardfork) -> eyre::Result<()> {
    const BUFFERED_GAS_LIMIT: u64 = 200_000_000;

    let mut env = virtual_env(hardfork)?;
    assert!(init_key(&mut env, 1)?.is_success());
    let master = register(&mut env, BOB)?;
    env.with_storage(|| {
        TIP20Token::from_address(PATH_USD_ADDRESS)?.change_transfer_policy_id(
            ALICE,
            ITIP20::changeTransferPolicyIdCall {
                newPolicyId: REJECT_ALL_POLICY_ID,
            },
        )
    })?;
    let deposits = (0..DEPOSITS_PER_BUCKET)
        .map(|tag| virtual_deposit(deposit_address(1, 0, master, tag as u16), None))
        .collect();

    let output = advance_virtual(&mut env, deposits)?;
    assert!(
        output.is_success(),
        "virtual deposit block failed: {output:?}"
    );
    eprintln!(
        "{hardfork:?} max virtual deposit block: {} gas",
        output.gas_used
    );
    assert!(
        output.gas_used <= BUFFERED_GAS_LIMIT,
        "max virtual deposit block used {} gas",
        output.gas_used
    );
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::ZERO);
    assert_eq!(env.pending_withdrawals().len(), DEPOSITS_PER_BUCKET);
    Ok(())
}

#[test]
fn system_advance_selects_child_anchor_and_reads_queue() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    env.advance_tempo(Vec::new(), Vec::new(), Vec::new())?;

    assert_eq!(env.l1_state.get_anchor(), Some(1));
    assert!(env.l1.requested(
        1,
        &ZonePortalStorage::new(PORTAL).current_deposit_queue_hash,
    ));
    Ok(())
}

#[test]
fn non_system_advance_reverts_before_selecting_or_reading_l1() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let output = env.call(SEQUENCER, ZONE_INBOX_ADDRESS, empty_advance(&env))?;

    assert!(output.is_revert());
    assert_eq!(output.bytes, IZoneInbox::OnlySequencer {}.abi_encode());
    assert_eq!(env.l1_state.get_anchor(), None);
    assert!(env.l1.storage_requests().is_empty());
    Ok(())
}

#[test]
fn advance_tempo_headers_activates_at_t13() -> eyre::Result<()> {
    for hardfork in [TempoHardfork::T12, TempoHardfork::T13] {
        let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
        let calldata = IZoneInbox::advanceTempoHeadersCall {
            headers: vec![alloy_rlp::encode(&env.child_header).into()],
        }
        .abi_encode();
        let output = env.call(Address::ZERO, ZONE_INBOX_ADDRESS, calldata)?;
        if hardfork == TempoHardfork::T12 {
            assert!(output.is_revert());
            let error = UnknownFunctionSelector::abi_decode(&output.bytes)?;
            assert_eq!(
                error.selector.as_slice(),
                &IZoneInbox::advanceTempoHeadersCall::SELECTOR
            );
        } else {
            assert!(output.is_success());
        }
        assert!(env.l1.storage_requests().is_empty());
    }
    Ok(())
}

#[test]
fn processed_enabled_token_count_activates_at_t13() -> eyre::Result<()> {
    let mut env = ZoneSpec {
        hardfork: TempoHardfork::T12,
        ..spec()
    }
    .apply()?;
    let calldata = IZoneInbox::processedEnabledTokenCountCall {}.abi_encode();

    let pre_t13 = env.call(ALICE, ZONE_INBOX_ADDRESS, &calldata)?;
    assert!(pre_t13.is_revert());
    let error = UnknownFunctionSelector::abi_decode(&pre_t13.bytes)?;
    assert_eq!(
        error.selector.as_slice(),
        &IZoneInbox::processedEnabledTokenCountCall::SELECTOR
    );

    let post_t13 = spec()
        .apply()?
        .static_call(ALICE, ZONE_INBOX_ADDRESS, &calldata)?;
    assert!(post_t13.is_success());
    assert_eq!(
        IZoneInbox::processedEnabledTokenCountCall::abi_decode_returns(&post_t13.bytes)?,
        0
    );
    Ok(())
}

#[test]
fn static_advance_and_delegate_call_revert_before_l1_reads() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let calldata = empty_advance(&env);
    let output = env.static_call(Address::ZERO, ZONE_INBOX_ADDRESS, &calldata)?;
    assert!(output.is_revert());
    assert!(output.bytes.is_empty());
    assert!(env.l1.storage_requests().is_empty());

    let output = call_precompile(
        &mut env.ctx,
        &mut env.precompiles,
        Address::ZERO,
        &calldata,
        u64::MAX,
        false,
        Address::repeat_byte(0x44),
        ZONE_INBOX_ADDRESS,
    )?;
    assert!(output.is_revert());
    assert_eq!(
        output.bytes,
        tempo_precompiles::DelegateCallNotAllowed {}.abi_encode()
    );
    assert!(env.l1.storage_requests().is_empty());
    Ok(())
}

#[test]
fn advance_rejects_a_preselected_anchor_before_child_selection() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    env.l1_state
        .read_l1_storage_unmetered(Address::ZERO, B256::ZERO, 0)?;
    let request_count = env.l1.storage_requests().len();

    let result = env.advance_tempo(Vec::new(), Vec::new(), Vec::new());

    assert!(result.is_err());
    assert_eq!(env.l1.storage_requests().len(), request_count);
    Ok(())
}

#[test]
fn child_anchor_storage_failure_is_fatal_and_rolls_back_checkpoint() -> eyre::Result<()> {
    let mut env = ZoneSpec {
        l1: MockL1Reader::failing_storage(),
        ..spec()
    }
    .apply()?;
    let result = env.advance_tempo(Vec::new(), Vec::new(), Vec::new());
    assert!(result.is_err(), "L1 storage failure must remain fatal");

    env.with_storage(|| -> eyre::Result<()> {
        assert_eq!(TempoState::new().tempo_block_number()?, 0);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn queue_head_mismatch_reverts_and_rolls_back() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let nonce = 1u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    let first = WithdrawalBounceBackDeposit {
        token: PATH_USD_ADDRESS,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 100,
    };
    let queued = env.queue_deposit(DepositType::WithdrawalBounceBack, first.clone());
    let second = WithdrawalBounceBackDeposit {
        amount: 200,
        ..first
    };
    env.queue_deposit(DepositType::WithdrawalBounceBack, second);

    let output = env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;
    assert!(output.is_revert());
    assert_eq!(
        output.bytes,
        IZoneInbox::InvalidDepositQueueHash {}.abi_encode()
    );

    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::ZERO);
    env.with_storage(|| -> eyre::Result<()> {
        assert_eq!(TempoState::new().tempo_block_number()?, 0);
        assert_eq!(
            ZoneInbox::new().processed_deposit_queue_hash.read()?,
            B256::ZERO
        );
        assert_eq!(ZoneInbox::new().processed_deposit_number.read()?, 0);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn enabled_token_is_initialized_before_deposit_processing() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let token = address!("0x20c00000000000000000000000000000000000aa");
    let anchored_policy = U256::from(7) | (U256::ONE << 64);
    let binding_slot = TIP403Registry::new().token_transfer_policies[token].base_slot();
    env.with_storage(|| StorageCtx.sstore(TIP403_REGISTRY_ADDRESS, binding_slot, anchored_policy))?;
    let enabled = EnabledToken {
        token,
        name: "Example Dollar".into(),
        symbol: "EXD".into(),
        currency: "USD".into(),
    };
    env.queue_token_enablement(&enabled);

    env.advance_tempo(Vec::new(), Vec::new(), vec![enabled])?;

    env.with_storage(|| -> eyre::Result<()> {
        let token = TIP20Token::from_address(token)?;
        assert!(token.is_initialized()?);
        assert_eq!(token.name()?, "Example Dollar");
        assert_eq!(token.next_quote_token()?, PATH_USD_ADDRESS);
        assert!(token.has_role_internal(ZONE_INBOX_ADDRESS, ISSUER_ROLE)?);
        assert!(token.has_role_internal(ZONE_OUTBOX_ADDRESS, ISSUER_ROLE)?);
        assert_eq!(
            StorageCtx.sload(TIP403_REGISTRY_ADDRESS, binding_slot)?,
            anchored_policy
        );
        Ok(())
    })?;
    Ok(())
}

#[test]
fn omitted_token_enablement_reverts() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    env.queue_token_enablement(&EnabledToken {
        token: address!("0x20c00000000000000000000000000000000000ab"),
        name: "Example Dollar".into(),
        symbol: "EXD".into(),
        currency: "USD".into(),
    });

    let output = env.advance_tempo(Vec::new(), Vec::new(), Vec::new())?;
    assert_eq!(
        output.bytes,
        IZoneInbox::InvalidTokenEnablementHash {}.abi_encode()
    );
    Ok(())
}

#[test]
fn malformed_nested_deposit_reverts_before_l1_reads() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let output = env.advance_tempo(
        vec![QueuedDeposit {
            depositType: DepositType::WithdrawalBounceBack,
            rejected: false,
            depositData: Bytes::from_static(b"malformed"),
        }],
        Vec::new(),
        Vec::new(),
    )?;

    assert!(output.is_revert());
    assert!(output.bytes.is_empty());
    assert!(env.l1.storage_requests().is_empty());
    Ok(())
}

#[test]
fn non_canonical_deposits_are_rejected() {
    let deposit = Deposit {
        token: Address::ZERO,
        sender: Address::ZERO,
        amount: 0,
        tempoRefundRecipient: Address::ZERO,
        keyIndex: U256::ZERO,
        encrypted: tempo_contracts::zones::DepositPayload {
            ephemeralPubkeyX: B256::ZERO,
            ephemeralPubkeyYParity: 0,
            ciphertext: Bytes::new(),
            nonce: [0; 12].into(),
            tag: [0; 16].into(),
        },
    };
    let bounce_back = WithdrawalBounceBackDeposit {
        token: Address::ZERO,
        to: Address::ZERO,
        amount: 0,
    };
    for (deposit_type, canonical) in [
        (DepositType::Deposit, deposit.abi_encode()),
        (DepositType::WithdrawalBounceBack, bounce_back.abi_encode()),
    ] {
        let mut non_canonical = canonical.clone();
        non_canonical.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        assert!(
            decode_deposits(
                vec![QueuedDeposit {
                    depositType: deposit_type,
                    rejected: false,
                    depositData: canonical.into(),
                }],
                true,
            )
            .is_ok()
        );
        assert!(
            decode_deposits(
                vec![QueuedDeposit {
                    depositType: deposit_type,
                    rejected: false,
                    depositData: non_canonical.into(),
                }],
                true,
            )
            .is_err()
        );
    }
}

#[test]
fn deposit_uses_child_anchor_key_and_mints_plaintext_recipient() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let fixture = EncryptedDepositFixture::new();
    let slot_x = seed_encryption_key(&env, &fixture);
    let (deposit, decryption) = encrypted_deposit(&fixture, fixture.to, 900);
    let queued = env.queue_deposit(DepositType::Deposit, deposit);

    env.advance_tempo(vec![queued], vec![decryption], Vec::new())?;

    assert_eq!(env.balance(PATH_USD_ADDRESS, fixture.to), U256::from(900));
    assert!(env.pending_withdrawals().is_empty());
    assert!(
        env.l1
            .storage_requests()
            .contains(&(PORTAL, B256::from(slot_x), 1))
    );
    Ok(())
}

#[test_case(TempoHardfork::T13, B256::repeat_byte(0xcc), false ; "memo before t15")]
#[test_case(TempoHardfork::T15, B256::repeat_byte(0xcc), true ; "memo from t15")]
#[test_case(TempoHardfork::T15, B256::ZERO, false ; "zero memo from t15")]
fn deposit_memo_is_minted_with_memo_from_t15(
    hardfork: TempoHardfork,
    memo: B256,
    minted_with_memo: bool,
) -> eyre::Result<()> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    let mut fixture = EncryptedDepositFixture::new();
    fixture.memo = memo;
    seed_encryption_key(&env, &fixture);
    let (deposit, decryption) = encrypted_deposit(&fixture, fixture.to, 900);
    let queued = env.queue_deposit(DepositType::Deposit, deposit);

    let output = env.advance_tempo(vec![queued], vec![decryption], Vec::new())?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, fixture.to), U256::from(900));
    let memo_mints = env
        .ctx
        .logs()
        .iter()
        .filter_map(|log| ITIP20::TransferWithMemo::decode_log(log).ok())
        .filter(|event| event.from.is_zero() && event.to == fixture.to && event.memo == memo)
        .count();
    assert_eq!(memo_mints, usize::from(minted_with_memo));
    Ok(())
}

#[test]
fn receive_policy_blocked_deposit_enqueues_bounce_back() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let (deposit, decryption) = encrypted_deposit(&fixture, fixture.to, 500);
    env.with_storage(|| {
        TIP403Registry::new().set_receive_policy(
            fixture.to,
            ITIP403Registry::setReceivePolicyCall {
                senderPolicyId: REJECT_ALL_POLICY_ID,
                tokenFilterId: ALLOW_ALL_POLICY_ID,
                recoveryAuthority: Address::ZERO,
            },
        )
    })?;
    let queued = env.queue_deposit(DepositType::Deposit, deposit);

    env.advance_tempo(vec![queued], vec![decryption], Vec::new())?;

    assert_eq!(env.balance(PATH_USD_ADDRESS, fixture.to), U256::ZERO);
    assert_eq!(
        env.balance(PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS),
        U256::ZERO
    );
    assert_single_bounce_back(&mut env, 500, ALICE);
    Ok(())
}

#[test]
fn invalid_encrypted_proof_bounces_without_mint() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let deposit = Deposit {
        tempoRefundRecipient: BOB,
        ..encrypted_deposit(&fixture, fixture.to, 333).0
    };
    let queued = env.queue_deposit(DepositType::Deposit, deposit);

    env.advance_tempo(vec![queued], vec![INVALID_DECRYPTION], Vec::new())?;

    assert_eq!(env.balance(PATH_USD_ADDRESS, fixture.to), U256::ZERO);
    assert_single_bounce_back(&mut env, 333, BOB);
    Ok(())
}

/// From T16 a failed encrypted deposit names its recipient, only when the payload decrypts, and
/// the reason, and its bounce-back carries the deposit's `depositHash`.
#[test_case(DepositFailureReason::InvalidCiphertext)]
#[test_case(DepositFailureReason::IdentityRejected)]
#[test_case(DepositFailureReason::MintFailed)]
fn failed_deposit_names_recipient_and_reason_from_t16(
    reason: DepositFailureReason,
) -> eyre::Result<()> {
    let mut env = ZoneSpec {
        hardfork: TempoHardfork::T16,
        ..spec()
    }
    .apply()?;
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let (deposit, mut decryption) = encrypted_deposit(&fixture, fixture.to, 500);
    match reason {
        DepositFailureReason::InvalidCiphertext => decryption = INVALID_DECRYPTION,
        // The recipient is in org 0, which accepts no deposits.
        DepositFailureReason::IdentityRejected => env
            .write_portal(env.child_header.inner.number, |portal| {
                portal.identity_enforced.write(true)
            }),
        DepositFailureReason::MintFailed => env.with_storage(|| {
            TIP403Registry::new().set_receive_policy(
                fixture.to,
                ITIP403Registry::setReceivePolicyCall {
                    senderPolicyId: REJECT_ALL_POLICY_ID,
                    tokenFilterId: ALLOW_ALL_POLICY_ID,
                    recoveryAuthority: Address::ZERO,
                },
            )
        })?,
        DepositFailureReason::__Invalid => unreachable!(),
    }
    let queued = env.queue_deposit(DepositType::Deposit, deposit);
    let deposit_hash = deposit_queue_head(&env);

    let output = env.advance_tempo(vec![queued], vec![decryption], Vec::new())?;
    assert!(output.is_success(), "{output:?}");

    let to = if reason == DepositFailureReason::InvalidCiphertext {
        Address::ZERO
    } else {
        fixture.to
    };
    let logs = env.ctx.logs();
    let failed = logs
        .iter()
        .filter_map(|log| DepositFailed::decode_log(log).ok())
        .map(|log| log.data)
        .collect::<Vec<_>>();
    assert_eq!(
        failed,
        [DepositFailed {
            depositHash: deposit_hash,
            sender: ALICE,
            to,
            token: PATH_USD_ADDRESS,
            amount: 500,
            reason,
        }]
    );
    assert!(
        !logs
            .iter()
            .any(|log| LegacyDepositFailed::decode_log(log).is_ok())
    );
    assert_eq!(env.balance(PATH_USD_ADDRESS, fixture.to), U256::ZERO);
    assert_bounce_back_deposit_hash(&mut env, Some(deposit_hash));
    Ok(())
}

#[test]
fn failed_deposit_keeps_the_legacy_event_and_tag_before_t16() -> eyre::Result<()> {
    let mut env = ZoneSpec {
        hardfork: TempoHardfork::T15,
        ..spec()
    }
    .apply()?;
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let (deposit, _) = encrypted_deposit(&fixture, fixture.to, 500);
    let queued = env.queue_deposit(DepositType::Deposit, deposit);
    let deposit_hash = deposit_queue_head(&env);

    let output = env.advance_tempo(vec![queued], vec![INVALID_DECRYPTION], Vec::new())?;
    assert!(output.is_success(), "{output:?}");

    let logs = env.ctx.logs();
    let legacy = logs
        .iter()
        .filter_map(|log| LegacyDepositFailed::decode_log(log).ok())
        .map(|log| log.data)
        .collect::<Vec<_>>();
    assert_eq!(
        legacy,
        [LegacyDepositFailed {
            depositHash: deposit_hash,
            sender: ALICE,
            token: PATH_USD_ADDRESS,
            amount: 500,
        }]
    );
    assert!(
        !logs
            .iter()
            .any(|log| DepositFailed::decode_log(log).is_ok())
    );
    assert_bounce_back_deposit_hash(&mut env, None);
    Ok(())
}

/// Queues `pending` bounced-back deposits checkpointed from `base`. Returns entries, hashes and
/// the encryption key's L1 slot.
fn queue_checkpointed_deposits(
    env: &ZoneEnv,
    pending: u64,
    base: Option<u64>,
) -> (Vec<QueuedDeposit>, Vec<B256>, U256) {
    let fixture = EncryptedDepositFixture::new();
    let key_slot = seed_encryption_key(env, &fixture);
    let deposit = encrypted_deposit(&fixture, BOB, 1).0;
    let mut hashes = vec![B256::ZERO];
    let entries = (0..pending)
        .map(|_| {
            let tail = *hashes.last().expect("starts with the empty queue hash");
            hashes.push(keccak256(
                (DepositType::Deposit, deposit.clone(), tail).abi_encode_params(),
            ));
            QueuedDeposit {
                depositType: DepositType::Deposit,
                rejected: false,
                depositData: deposit.abi_encode().into(),
            }
        })
        .collect();
    env.write_portal(env.child_header.inner.number, |portal| {
        portal.deposit_count.write(pending)?;
        portal
            .current_deposit_queue_hash
            .write(hashes[pending as usize])?;
        let Some(base) = base else { return Ok(()) };
        portal.deposit_bucket_base.write(base)?;
        for position in (base..=pending).step_by(DEPOSITS_PER_BUCKET) {
            portal.deposit_buckets.push(PortalDepositBucket {
                hash: hashes[position as usize],
            })?;
        }
        Ok(())
    });
    (entries, hashes[1..].to_vec(), key_slot)
}

/// Returns the processed position after advancing with `supplied` entries, or `None` on revert.
#[test_case(5, None, 5, false => Some(5))]
#[test_case(230, Some(0), 230, false => Some(230))]
#[test_case(231, Some(0), 230, false => Some(230))]
#[test_case(231, Some(0), 230, true => None)]
#[test_case(231, Some(0), 231, false => None)]
#[test_case(231, Some(0), 229, false => None)]
#[test_case(331, Some(100), 100, false => Some(100))]
#[test_case(331, Some(100), 230, false => None)]
fn t15_range_ends_at_head_or_next_checkpoint(
    pending: u64,
    base: Option<u64>,
    supplied: usize,
    corrupt_checkpoint: bool,
) -> Option<u64> {
    let mut env = ZoneSpec {
        hardfork: TempoHardfork::T15,
        ..spec()
    }
    .apply()
    .unwrap();
    let (entries, hashes, key_slot) = queue_checkpointed_deposits(&env, pending, base);
    if corrupt_checkpoint {
        env.write_portal(env.child_header.inner.number, |portal| {
            portal.deposit_buckets[1]
                .hash
                .write(B256::repeat_byte(0xee))
        });
    }

    let output = env
        .advance_tempo(
            entries[..supplied].to_vec(),
            vec![INVALID_DECRYPTION; supplied],
            Vec::new(),
        )
        .unwrap();
    if output.is_revert() {
        assert_eq!(
            output.bytes,
            IZoneInbox::InvalidDepositQueueHash {}.abi_encode()
        );
        // The range is bound after processing, so single-entry prewarm simulations still warm.
        let block = env.child_header.inner.number;
        assert!(
            env.l1
                .storage_requests()
                .contains(&(PORTAL, B256::from(key_slot), block))
        );
        return None;
    }
    let inbox = env.with_storage(|| {
        let inbox = ZoneInbox::new();
        (
            inbox.processed_deposit_number().unwrap(),
            inbox.processed_deposit_queue_hash().unwrap(),
        )
    });
    assert_eq!(inbox.1, hashes[supplied - 1]);
    Some(inbox.0)
}

#[test]
fn missing_and_extra_decryption_data_revert() -> eyre::Result<()> {
    let fixture = EncryptedDepositFixture::new();
    let (deposit, _) = encrypted_deposit(&fixture, BOB, 1);
    let mut missing = spec().apply()?;
    let queued = missing.queue_deposit(DepositType::Deposit, deposit);
    let output = missing.advance_tempo(vec![queued], Vec::new(), Vec::new())?;
    assert!(output.is_revert());
    assert_eq!(
        output.bytes,
        IZoneInbox::MissingDecryptionData {}.abi_encode()
    );

    let mut extra = spec().apply()?;
    let output = extra.advance_tempo(Vec::new(), vec![INVALID_DECRYPTION], Vec::new())?;
    assert!(output.is_revert());
    assert_eq!(
        output.bytes,
        IZoneInbox::ExtraDecryptionData {}.abi_encode()
    );
    Ok(())
}

#[test]
fn refund_is_readable_by_owner_and_sequencer_and_claimable_once() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    env.with_storage(|| {
        ZoneInbox::new().withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].write(444)
    })?;

    let calldata = IZoneInbox::refundsCall {
        token: PATH_USD_ADDRESS,
        owner: BOB,
    }
    .abi_encode();
    for reader in [BOB, SEQUENCER] {
        let output = env.call(reader, ZONE_INBOX_ADDRESS, &calldata)?;
        assert_eq!(
            IZoneInbox::refundsCall::abi_decode_returns(&output.bytes)?,
            444
        );
    }
    let outsider_output = env.call(ALICE, ZONE_INBOX_ADDRESS, &calldata)?;
    assert!(outsider_output.is_revert());
    assert_eq!(
        outsider_output.bytes,
        IZoneInbox::Unauthorized {}.abi_encode()
    );

    let calldata = IZoneInbox::claimRefundCall {
        token: PATH_USD_ADDRESS,
    }
    .abi_encode();

    let output = env.call(BOB, ZONE_INBOX_ADDRESS, &calldata)?;
    assert_eq!(
        IZoneInbox::claimRefundCall::abi_decode_returns(&output.bytes)?,
        444
    );
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::from(444));
    let repeated = env.call(BOB, ZONE_INBOX_ADDRESS, calldata)?;
    assert!(repeated.is_revert());
    assert_eq!(repeated.bytes, IZoneInbox::NoRefund {}.abi_encode());
    assert_eq!(
        env.with_storage(
            || ZoneInbox::new().withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].read()
        )?,
        0
    );
    Ok(())
}

#[test_case(TempoHardfork::T14, SEQUENCER => true)]
#[test_case(TempoHardfork::T14, Address::ZERO => false)]
#[test_case(TempoHardfork::T15, SEQUENCER => false)]
#[test_case(TempoHardfork::T15, Address::ZERO => true)]
fn refund_system_caller_replaces_sequencer_from_t15(
    hardfork: TempoHardfork,
    caller: Address,
) -> bool {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply().unwrap();
    env.with_storage(|| ZoneInbox::new().withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].write(444))
        .unwrap();

    let calldata = IZoneInbox::refundsCall {
        token: PATH_USD_ADDRESS,
        owner: BOB,
    }
    .abi_encode();
    let output = env.call(caller, ZONE_INBOX_ADDRESS, &calldata).unwrap();
    if output.is_revert() {
        assert_eq!(output.bytes, IZoneInbox::Unauthorized {}.abi_encode());
        false
    } else {
        assert_eq!(
            IZoneInbox::refundsCall::abi_decode_returns(&output.bytes).unwrap(),
            444
        );
        true
    }
}

#[test_case(TempoHardfork::T14 => false)]
#[test_case(TempoHardfork::T15 => true)]
fn refund_is_readable_by_the_owners_org_admin_from_t15(hardfork: TempoHardfork) -> bool {
    let admin = Address::with_last_byte(0xad);
    let mut env = ZoneSpec { hardfork, ..spec() }.apply().unwrap();
    env.with_storage(|| {
        let mut identity = ZoneIdentity::new();
        let org = identity.create_org(ALICE, ALICE, admin)?;
        identity.add_members(admin, org, &[BOB])
    })
    .unwrap();
    let calldata = IZoneInbox::refundsCall {
        token: PATH_USD_ADDRESS,
        owner: BOB,
    }
    .abi_encode();
    let output = env.call(admin, ZONE_INBOX_ADDRESS, &calldata).unwrap();
    if output.is_revert() {
        assert_eq!(output.bytes, IZoneInbox::Unauthorized {}.abi_encode());
    }
    !output.is_revert()
}

#[test_case(TempoHardfork::T12, 0u128.abi_encode())]
#[test_case(TempoHardfork::T13, IZoneInbox::NoRefund {}.abi_encode())]
fn claim_refund_zero_amount_is_gated_by_t13(
    hardfork: TempoHardfork,
    expected: Vec<u8>,
) -> eyre::Result<()> {
    let output = ZoneSpec { hardfork, ..spec() }.apply()?.call(
        BOB,
        ZONE_INBOX_ADDRESS,
        IZoneInbox::claimRefundCall {
            token: PATH_USD_ADDRESS,
        }
        .abi_encode(),
    )?;
    assert_eq!(output.is_revert(), hardfork.is_t13());
    assert_eq!(output.bytes, expected);
    Ok(())
}

#[test_case(TempoHardfork::T14, TIP20Error::policy_forbids())]
#[test_case(TempoHardfork::T15, TIP20Error::contract_paused())]
fn claim_refund_reverts_with_the_mint_error_from_t15(
    hardfork: TempoHardfork,
    expected: TIP20Error,
) -> eyre::Result<()> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    env.with_storage(|| {
        ZoneInbox::new().withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].write(444)?;
        StorageCtx.sstore(PATH_USD_ADDRESS, tip20::slots::PAUSED, U256::ONE)
    })?;

    let output = env.call(
        BOB,
        ZONE_INBOX_ADDRESS,
        IZoneInbox::claimRefundCall {
            token: PATH_USD_ADDRESS,
        }
        .abi_encode(),
    )?;
    assert!(output.is_revert());
    assert_eq!(output.bytes, expected.abi_encode());
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::ZERO);
    Ok(())
}

#[test]
fn failed_withdrawal_bounce_back_parks_refund() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let nonce = 8u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    let token = address!("0x20c00000000000000000000000000000000000cc");
    let deposit = WithdrawalBounceBackDeposit {
        token,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 555,
    };
    let queued = env.queue_deposit(DepositType::WithdrawalBounceBack, deposit);

    env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;

    assert_eq!(
        env.with_storage(|| ZoneInbox::new().withdrawal_bounce_backs[token][BOB].read())?,
        555
    );
    assert!(env.pending_withdrawals().is_empty());
    Ok(())
}

#[test]
fn withdrawal_bounce_back_consumes_fallback_nonce() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let nonce = 7u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    let deposit = WithdrawalBounceBackDeposit {
        token: PATH_USD_ADDRESS,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 321,
    };
    let queued = env.queue_deposit(DepositType::WithdrawalBounceBack, deposit);

    env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;

    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::from(321));
    assert!(env.pending_withdrawals().is_empty());
    assert_eq!(
        env.with_storage(|| ZoneOutbox::new().fallback_recipient(nonce))?,
        Address::ZERO
    );
    Ok(())
}

#[test_case(TempoHardfork::T13 ; "before t15")]
#[test_case(TempoHardfork::T15 ; "from t15")]
fn withdrawal_bounce_back_processed_carries_fallback_nonce_from_t15(
    hardfork: TempoHardfork,
) -> eyre::Result<()> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    let nonce = 9u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    let deposit = WithdrawalBounceBackDeposit {
        token: PATH_USD_ADDRESS,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 321,
    };
    let queued = env.queue_deposit(DepositType::WithdrawalBounceBack, deposit);

    env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;

    let logs = env.ctx.logs();
    let current = logs
        .iter()
        .filter_map(|log| WithdrawalBounceBackProcessed::decode_log(log).ok())
        .collect::<Vec<_>>();
    let legacy = logs
        .iter()
        .filter_map(|log| LegacyWithdrawalBounceBackProcessed::decode_log(log).ok())
        .count();
    if hardfork >= TempoHardfork::T15 {
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].zoneFallbackRecipient, BOB);
        assert_eq!(current[0].fallbackNonce, nonce);
        assert_eq!(current[0].amount, 321);
        assert_eq!(legacy, 0);
    } else {
        assert!(current.is_empty());
        assert_eq!(legacy, 1);
    }
    Ok(())
}

#[test_case(TempoHardfork::T15 ; "before t16")]
#[test_case(TempoHardfork::T16 ; "from t16")]
fn withdrawal_bounce_back_pending_carries_fallback_nonce_from_t16(
    hardfork: TempoHardfork,
) -> eyre::Result<()> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    let nonce = 8u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    // An uninitialized token, so the mint fails and the bounce-back is held.
    let token = address!("0x20c00000000000000000000000000000000000cc");
    let deposit = WithdrawalBounceBackDeposit {
        token,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 555,
    };
    let queued = env.queue_deposit(DepositType::WithdrawalBounceBack, deposit);

    env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;

    let logs = env.ctx.logs();
    let current = logs
        .iter()
        .filter_map(|log| WithdrawalBounceBackPending::decode_log(log).ok())
        .map(|log| log.data)
        .collect::<Vec<_>>();
    let legacy = logs
        .iter()
        .filter_map(|log| LegacyWithdrawalBounceBackPending::decode_log(log).ok())
        .map(|log| log.data)
        .collect::<Vec<_>>();
    if hardfork >= TempoHardfork::T16 {
        assert_eq!(
            current,
            [WithdrawalBounceBackPending {
                zoneFallbackRecipient: BOB,
                fallbackNonce: nonce,
                token,
                amount: 555,
            }]
        );
        assert!(legacy.is_empty());
    } else {
        assert!(current.is_empty());
        assert_eq!(
            legacy,
            [LegacyWithdrawalBounceBackPending {
                zoneFallbackRecipient: BOB,
                token,
                amount: 555,
            }]
        );
    }
    Ok(())
}

#[test_case(TempoHardfork::T12, true, false)]
#[test_case(TempoHardfork::T12, false, true)]
#[test_case(TempoHardfork::T13, true, true)]
#[test_case(TempoHardfork::T13, false, false)]
fn bridged_credits_use_recipient_policy_from_t13(
    hardfork: TempoHardfork,
    recipient_allowed: bool,
    authorized: bool,
) -> eyre::Result<()> {
    let (recipient, mint_recipient) = if recipient_allowed {
        (ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID)
    } else {
        (REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID)
    };
    let mut env = ZoneSpec {
        hardfork,
        tokens: vec![path_usd().with_transfer_policy(TIP403Setup::compound(
            REJECT_ALL_POLICY_ID,
            recipient,
            mint_recipient,
        ))],
        ..spec()
    }
    .apply()?;
    env.with_storage(|| -> eyre::Result<()> {
        let token = TIP20Token::from_address(PATH_USD_ADDRESS)?;
        let credited = U256::from(if authorized { 100 } else { 0 });
        let balance = |account| token.balance_of(ITIP20::balanceOfCall { account });
        let mut inbox = ZoneInbox::new();
        assert_eq!(inbox.try_mint(PATH_USD_ADDRESS, ALICE, 100)?, authorized);
        assert_eq!(balance(ALICE)?, credited);

        let mut outbox = ZoneOutbox::new();
        outbox.seed_fallback_recipient(7, BOB)?;
        inbox.process_withdrawal_bounce_back(
            &mut outbox,
            WithdrawalBounceBackDeposit {
                token: PATH_USD_ADDRESS,
                to: Address::left_padding_from(&7u64.to_be_bytes()),
                amount: 100,
            },
        )?;
        assert_eq!(outbox.fallback_recipient(7)?, Address::ZERO);
        assert_eq!(balance(BOB)?, credited);
        assert_eq!(
            inbox.withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].read()?,
            if authorized { 0 } else { 100 }
        );

        inbox.withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].write(100)?;
        if authorized {
            assert_eq!(inbox.claim_refund(BOB, PATH_USD_ADDRESS)?, 100);
        } else {
            assert!(inbox.claim_refund(BOB, PATH_USD_ADDRESS).is_err());
        }
        assert_eq!(balance(BOB)?, credited + credited);
        assert_eq!(
            inbox.withdrawal_bounce_backs[PATH_USD_ADDRESS][BOB].read()?,
            if authorized { 0 } else { 100 }
        );
        assert_eq!(balance(RECEIVE_POLICY_GUARD_ADDRESS)?, U256::ZERO);
        Ok(())
    })?;
    assert!(env.pending_withdrawals().is_empty());
    Ok(())
}

// --- TIP-1094 virtual deposits ---

const ZVDA_KEY: B256 = B256::repeat_byte(0x5a);
const VIRTUAL_AMOUNT: u128 = 100;

fn deposit_address(version: u8, zone_id: u32, master_id: u32, tag: u16) -> Address {
    let mut plaintext = [0u8; 6];
    plaintext[..4].copy_from_slice(&master_id.to_be_bytes());
    plaintext[4..].copy_from_slice(&tag.to_be_bytes());
    ZoneDepositAddress {
        zone_id,
        version,
        ciphertext: crate::ff1::encrypt(&ZVDA_KEY.0, version, zone_id, plaintext).into(),
    }
    .encode()
}

fn virtual_deposit(destination: Address, memo: Option<B256>) -> VirtualDeposit {
    VirtualDeposit {
        token: PATH_USD_ADDRESS,
        originator: ALICE,
        amount: VIRTUAL_AMOUNT,
        destination,
        hasMemo: memo.is_some(),
        memo: memo.unwrap_or_default(),
    }
}

/// A Zone with zone ID 0 (no portal), so deposit addresses of zone 0 resolve against it.
fn virtual_env(hardfork: TempoHardfork) -> eyre::Result<ZoneEnv> {
    Ok(ZoneSpec {
        sequencer: SEQUENCER,
        hardfork,
        tokens: vec![path_usd()],
        ..Default::default()
    }
    .apply()?)
}

fn init_key(env: &mut ZoneEnv, version: u8) -> PrecompileResult {
    env.call(
        Address::ZERO,
        ZONE_INBOX_ADDRESS,
        IZoneInbox::initializeVirtualAddressKeyCall {
            version,
            key: ZVDA_KEY,
        }
        .abi_encode(),
    )
}

/// Registers `recipient` in the zone registry under zone ID 0.
fn register(env: &mut ZoneEnv, recipient: Address) -> eyre::Result<u32> {
    env.with_storage(|| {
        let id = crate::address_registry::ZoneAddressRegistry::new()
            .register_master(0, recipient, Address::ZERO, B256::random())
            .map_err(|err| eyre::eyre!("{err:?}"))?;
        Ok(u32::from_be_bytes(id.0))
    })
}

/// Advances with virtual deposits, each paired with the sequencer's `rejected` flag.
fn advance_virtual_flagged(
    env: &mut ZoneEnv,
    deposits: Vec<(VirtualDeposit, bool)>,
) -> PrecompileResult {
    let queued = deposits
        .into_iter()
        .map(|(deposit, rejected)| QueuedDeposit {
            rejected,
            ..env.queue_deposit(DepositType::ZoneVirtual, deposit)
        })
        .collect();
    env.advance_tempo(queued, Vec::new(), Vec::new())
}

fn advance_virtual(env: &mut ZoneEnv, deposits: Vec<VirtualDeposit>) -> PrecompileResult {
    advance_virtual_flagged(env, deposits.into_iter().map(|d| (d, false)).collect())
}

#[test]
fn virtual_deposit_credits_registered_recipient() -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T15)?;
    assert!(init_key(&mut env, 1)?.is_success());
    let master = register(&mut env, BOB)?;

    let output = advance_virtual(
        &mut env,
        vec![
            virtual_deposit(deposit_address(1, 0, master, 7), None),
            virtual_deposit(
                deposit_address(1, 0, master, 8),
                Some(B256::repeat_byte(0x33)),
            ),
        ],
    )?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(
        env.balance(PATH_USD_ADDRESS, BOB),
        U256::from(2 * VIRTUAL_AMOUNT)
    );
    assert!(env.pending_withdrawals().is_empty());
    Ok(())
}

#[test_case(deposit_address(1, 0, 1_000, 0) ; "unregistered master")]
#[test_case(deposit_address(2, 0, 0, 0) ; "uninitialized version")]
#[test_case(deposit_address(1, 9, 0, 0) ; "other zone")]
#[test_case(deposit_address(0, 0, 0, 0) ; "version zero")]
#[test_case(BOB ; "not a deposit address")]
fn failed_virtual_deposit_refunds_the_originator(destination: Address) -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T15)?;
    assert!(init_key(&mut env, 1)?.is_success());
    assert_eq!(register(&mut env, BOB)?, 0);

    let output = advance_virtual(&mut env, vec![virtual_deposit(destination, None)])?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::ZERO);
    assert_single_bounce_back(&mut env, VIRTUAL_AMOUNT, ALICE);
    Ok(())
}

#[test]
fn virtual_deposit_blocked_by_recipient_policy_refunds_the_originator() -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T15)?;
    assert!(init_key(&mut env, 1)?.is_success());
    let master = register(&mut env, BOB)?;
    env.with_storage(|| {
        TIP20Token::from_address(PATH_USD_ADDRESS)?.change_transfer_policy_id(
            ALICE,
            ITIP20::changeTransferPolicyIdCall {
                newPolicyId: REJECT_ALL_POLICY_ID,
            },
        )
    })?;

    let output = advance_virtual(
        &mut env,
        vec![virtual_deposit(deposit_address(1, 0, master, 0), None)],
    )?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::ZERO);
    assert_single_bounce_back(&mut env, VIRTUAL_AMOUNT, ALICE);
    Ok(())
}

#[test]
fn virtual_deposits_are_malformed_before_t15() -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T14)?;
    let output = advance_virtual(
        &mut env,
        vec![virtual_deposit(deposit_address(1, 0, 0, 0), None)],
    )?;
    assert!(output.is_revert());
    assert!(output.bytes.is_empty(), "malformed calldata reverts empty");
    Ok(())
}

#[test]
fn virtual_address_keys_initialize_once_and_in_order() -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T15)?;
    let not_system = env.call(
        SEQUENCER,
        ZONE_INBOX_ADDRESS,
        IZoneInbox::initializeVirtualAddressKeyCall {
            version: 1,
            key: ZVDA_KEY,
        }
        .abi_encode(),
    )?;
    assert_eq!(not_system.bytes, IZoneInbox::OnlySequencer {}.abi_encode());

    for version in [0, 2] {
        assert_eq!(
            init_key(&mut env, version)?.bytes,
            IZoneInbox::InvalidAddressKeyVersion { version }.abi_encode()
        );
    }
    assert!(init_key(&mut env, 1)?.is_success());
    assert_eq!(
        init_key(&mut env, 1)?.bytes,
        IZoneInbox::InvalidAddressKeyVersion { version: 1 }.abi_encode()
    );
    assert!(init_key(&mut env, 2)?.is_success());

    let mut legacy = virtual_env(TempoHardfork::T14)?;
    assert!(init_key(&mut legacy, 1)?.is_revert());
    Ok(())
}

#[test]
fn rejected_virtual_deposit_refunds_the_originator_without_crediting() -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T15)?;
    assert!(init_key(&mut env, 1)?.is_success());
    let master = register(&mut env, BOB)?;

    let output = advance_virtual_flagged(
        &mut env,
        vec![
            (
                virtual_deposit(deposit_address(1, 0, master, 1), None),
                true,
            ),
            (
                virtual_deposit(deposit_address(1, 0, master, 2), None),
                false,
            ),
        ],
    )?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(
        env.balance(PATH_USD_ADDRESS, BOB),
        U256::from(VIRTUAL_AMOUNT)
    );
    assert_single_bounce_back(&mut env, VIRTUAL_AMOUNT, ALICE);
    Ok(())
}

/// From T16 a failed virtual deposit's bounce-back carries the deposit's `depositHash`, whether
/// the sequencer rejected it, its address did not resolve, its recipient's org rejected the
/// originator or its mint failed. Only a deposit that resolved emits `VirtualDepositFailed`.
#[test_case(false, true, false, false ; "rejected")]
#[test_case(false, false, false, false ; "unresolved")]
#[test_case(true, false, true, false ; "identity rejected")]
#[test_case(true, false, false, true ; "mint failed")]
fn failed_virtual_deposit_bounce_back_carries_deposit_hash_from_t16(
    registered: bool,
    rejected: bool,
    identity_enforced: bool,
    blocked: bool,
) -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T16)?;
    assert!(init_key(&mut env, 1)?.is_success());
    let master = if registered {
        register(&mut env, BOB)?
    } else {
        1_000
    };
    // BOB is in org 0, which accepts no deposits.
    if identity_enforced {
        env.write_portal(env.child_header.inner.number, |portal| {
            portal.identity_enforced.write(true)
        });
    }
    if blocked {
        env.with_storage(|| {
            TIP20Token::from_address(PATH_USD_ADDRESS)?.change_transfer_policy_id(
                ALICE,
                ITIP20::changeTransferPolicyIdCall {
                    newPolicyId: REJECT_ALL_POLICY_ID,
                },
            )
        })?;
    }
    let queued = QueuedDeposit {
        rejected,
        ..env.queue_deposit(
            DepositType::ZoneVirtual,
            virtual_deposit(deposit_address(1, 0, master, 0), None),
        )
    };
    let deposit_hash = deposit_queue_head(&env);

    let output = env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::ZERO);
    assert_single_bounce_back(&mut env, VIRTUAL_AMOUNT, ALICE);
    assert_bounce_back_deposit_hash(&mut env, Some(deposit_hash));
    let failed = env
        .ctx
        .logs()
        .iter()
        .filter_map(|log| IZoneInbox::VirtualDepositFailed::decode_log(log).ok())
        .map(|log| (log.data.to, log.data.depositHash))
        .collect::<Vec<_>>();
    assert_eq!(
        failed,
        Vec::from_iter(registered.then_some((BOB, deposit_hash)))
    );
    Ok(())
}

#[test]
fn rejected_flag_is_ignored_on_withdrawal_bounce_backs() -> eyre::Result<()> {
    let mut env = spec().apply()?;
    let nonce = 7u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    let deposit = WithdrawalBounceBackDeposit {
        token: PATH_USD_ADDRESS,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 321,
    };
    let queued = QueuedDeposit {
        rejected: true,
        ..env.queue_deposit(DepositType::WithdrawalBounceBack, deposit)
    };

    let output = env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::from(321));
    assert!(env.pending_withdrawals().is_empty());
    Ok(())
}

#[test]
fn unmetered_resolution_matches_the_metered_lookup() -> eyre::Result<()> {
    let mut env = virtual_env(TempoHardfork::T15)?;
    assert!(init_key(&mut env, 1)?.is_success());
    let master = register(&mut env, BOB)?;

    env.with_storage(|| -> eyre::Result<()> {
        let inbox = ZoneInbox::new();
        let resolve = |destination, charge_gas| -> eyre::Result<Option<Address>> {
            Ok(inbox
                .resolve_virtual_deposit(0, destination, charge_gas)
                .map_err(|err| eyre::eyre!("{err:?}"))?
                .ok()
                .map(|resolved| resolved.recipient))
        };
        for charge_gas in [true, false] {
            assert_eq!(
                resolve(deposit_address(1, 0, master, 3), charge_gas)?,
                Some(BOB)
            );
            for destination in [
                deposit_address(1, 0, 1_000, 0),
                deposit_address(2, 0, master, 0),
                deposit_address(1, 9, master, 0),
                deposit_address(0, 0, master, 0),
                BOB,
            ] {
                assert_eq!(resolve(destination, charge_gas)?, None, "{destination}");
            }
        }
        Ok(())
    })
}

// --- TIP-1196 symmetric deposits ---

const TEMPO_CHAIN_ID: u64 = 4217;
const SYMMETRIC_AMOUNT: u128 = 250;

fn symmetric_key() -> crate::symmetric_deposit::SymmetricDepositKey {
    crate::symmetric_deposit::SymmetricDepositKey {
        version: 1,
        aes_key: [0x11; 32],
        blind_key: [0x22; 32],
    }
}

/// The chain ID of the Zone [`symmetric_env`] runs, whose parent is Tempo mainnet.
fn symmetric_zone_chain_id() -> u64 {
    zone_primitives::constants::zone_chain_id(
        TEMPO_CHAIN_ID,
        crate::address_registry::zone_id(PORTAL),
    )
    .expect("valid zone chain ID")
}

/// A Zone whose chain ID encodes Tempo mainnet as its parent.
fn symmetric_env(hardfork: TempoHardfork) -> eyre::Result<ZoneEnv> {
    Ok(ZoneSpec {
        hardfork,
        chain_id: Some(symmetric_zone_chain_id()),
        ..spec()
    }
    .apply()?)
}

/// A deposit to `recipient` with `memo`, issued for this Zone under [`symmetric_key`].
fn symmetric_deposit(recipient: Address, memo: B256) -> SymmetricDeposit {
    let code = crate::symmetric_deposit::issue(
        &symmetric_key(),
        symmetric_zone_chain_id(),
        recipient,
        memo,
        &[7; 32],
        B256::ZERO,
    );
    SymmetricDeposit {
        token: PATH_USD_ADDRESS,
        sender: ALICE,
        amount: SYMMETRIC_AMOUNT,
        tempoRefundRecipient: BOB,
        payload: tempo_contracts::zones::SymmetricPayload {
            c0: code.c0,
            c1: code.c1,
            tag: code.tag,
        },
    }
}

/// The sequencer's opening of `deposit` with [`symmetric_key`].
fn symmetric_opening(deposit: &SymmetricDeposit) -> SymmetricOpening {
    crate::symmetric_deposit::open(
        &[symmetric_key()],
        symmetric_zone_chain_id(),
        &deposit.payload,
    )
}

#[test_case(B256::ZERO, false ; "zero memo mints")]
#[test_case(B256::repeat_byte(0xcc), true ; "memo mints with memo")]
fn opened_symmetric_deposit_credits_the_recipient(
    memo: B256,
    minted_with_memo: bool,
) -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    let deposit = symmetric_deposit(SEQUENCER, memo);
    let opening = symmetric_opening(&deposit);
    assert!(opening.opened);
    let queued = env.queue_deposit(DepositType::SymmetricDeposit, deposit);

    let output = env.advance_tempo_symmetric(vec![queued], vec![opening])?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(
        env.balance(PATH_USD_ADDRESS, SEQUENCER),
        U256::from(SYMMETRIC_AMOUNT)
    );
    assert!(env.pending_withdrawals().is_empty());
    let memo_mints = env
        .ctx
        .logs()
        .iter()
        .filter_map(|log| ITIP20::TransferWithMemo::decode_log(log).ok())
        .filter(|event| event.from.is_zero() && event.to == SEQUENCER && event.memo == memo)
        .count();
    assert_eq!(memo_mints, usize::from(minted_with_memo));
    Ok(())
}

#[test]
fn unopened_symmetric_deposit_bounces_to_the_refund_recipient() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    let queued = env.queue_deposit(
        DepositType::SymmetricDeposit,
        symmetric_deposit(SEQUENCER, B256::ZERO),
    );

    let output = env.advance_tempo_symmetric(vec![queued], vec![SymmetricOpening::default()])?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, SEQUENCER), U256::ZERO);
    assert_single_bounce_back(&mut env, SYMMETRIC_AMOUNT, BOB);
    Ok(())
}

/// From T16 a bounced symmetric deposit's refund carries its depositHash, and its
/// `DepositFailed` names the opened recipient and why, or no recipient when unopened.
#[test_case(false, Address::ZERO, DepositFailureReason::InvalidCiphertext ; "unopened")]
#[test_case(true, SEQUENCER, DepositFailureReason::MintFailed ; "mint failed")]
fn failed_symmetric_deposit_bounce_back_carries_deposit_hash_from_t16(
    opened: bool,
    to: Address,
    reason: DepositFailureReason,
) -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T16)?;
    env.with_storage(|| {
        TIP403Registry::new().set_receive_policy(
            SEQUENCER,
            ITIP403Registry::setReceivePolicyCall {
                senderPolicyId: REJECT_ALL_POLICY_ID,
                tokenFilterId: ALLOW_ALL_POLICY_ID,
                recoveryAuthority: Address::ZERO,
            },
        )
    })?;
    let deposit = symmetric_deposit(SEQUENCER, B256::ZERO);
    let opening = if opened {
        symmetric_opening(&deposit)
    } else {
        SymmetricOpening::default()
    };
    let queued = env.queue_deposit(DepositType::SymmetricDeposit, deposit);
    let deposit_hash = deposit_queue_head(&env);

    let output = env.advance_tempo_symmetric(vec![queued], vec![opening])?;
    assert!(output.is_success(), "{output:?}");
    assert_single_bounce_back(&mut env, SYMMETRIC_AMOUNT, BOB);
    assert_bounce_back_deposit_hash(&mut env, Some(deposit_hash));
    let failed = env
        .ctx
        .logs()
        .iter()
        .filter_map(|log| DepositFailed::decode_log(log).ok())
        .map(|log| (log.data.depositHash, log.data.to, log.data.reason))
        .collect::<Vec<_>>();
    assert_eq!(failed, vec![(deposit_hash, to, reason)]);
    Ok(())
}

#[test]
fn policy_blocked_symmetric_deposit_bounces() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    env.with_storage(|| {
        TIP403Registry::new().set_receive_policy(
            SEQUENCER,
            ITIP403Registry::setReceivePolicyCall {
                senderPolicyId: REJECT_ALL_POLICY_ID,
                tokenFilterId: ALLOW_ALL_POLICY_ID,
                recoveryAuthority: Address::ZERO,
            },
        )
    })?;
    let deposit = symmetric_deposit(SEQUENCER, B256::ZERO);
    let opening = symmetric_opening(&deposit);
    let queued = env.queue_deposit(DepositType::SymmetricDeposit, deposit);

    let output = env.advance_tempo_symmetric(vec![queued], vec![opening])?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, SEQUENCER), U256::ZERO);
    assert_single_bounce_back(&mut env, SYMMETRIC_AMOUNT, BOB);
    Ok(())
}

/// A full block of symmetric deposits that each bounce, unopened or opened and then refused by
/// the token's transfer policy, fits the system transaction budget.
#[test_case(false ; "unopened")]
#[test_case(true ; "opened then refused")]
fn max_symmetric_deposit_block_fits_system_gas_budget(opened: bool) -> eyre::Result<()> {
    const BUFFERED_GAS_LIMIT: u64 = 200_000_000;

    let mut env = symmetric_env(TempoHardfork::T15)?;
    env.with_storage(|| {
        TIP20Token::from_address(PATH_USD_ADDRESS)?.change_transfer_policy_id(
            ALICE,
            ITIP20::changeTransferPolicyIdCall {
                newPolicyId: REJECT_ALL_POLICY_ID,
            },
        )
    })?;
    let (queued, openings) = (0..DEPOSITS_PER_BUCKET)
        .map(|_| {
            let deposit = symmetric_deposit(SEQUENCER, B256::ZERO);
            let opening = if opened {
                symmetric_opening(&deposit)
            } else {
                SymmetricOpening::default()
            };
            (
                env.queue_deposit(DepositType::SymmetricDeposit, deposit),
                opening,
            )
        })
        .unzip();

    let output = env.advance_tempo_symmetric(queued, openings)?;
    assert!(output.is_success(), "{output:?}");
    assert!(
        output.gas_used <= BUFFERED_GAS_LIMIT,
        "max symmetric deposit block used {} gas",
        output.gas_used
    );
    assert_eq!(env.balance(PATH_USD_ADDRESS, SEQUENCER), U256::ZERO);
    assert_eq!(env.pending_withdrawals().len(), DEPOSITS_PER_BUCKET);
    Ok(())
}

/// An opened deposit whose recipient's org does not accept the L1 sender bounces while
/// ZoneIdentity is enforced, and mints when it is not.
#[test_case(false ; "not enforced mints")]
#[test_case(true ; "enforced and refused bounces")]
fn symmetric_deposit_refused_by_the_recipients_org_bounces(enforced: bool) -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    env.write_portal(env.child_header.inner.number, |portal| {
        portal.identity_enforced.write(enforced)
    });
    let registrar = Address::with_last_byte(0xad);
    env.with_storage(|| {
        let mut identity = ZoneIdentity::new();
        let org = identity.create_org(registrar, registrar, registrar)?;
        identity.add_members(registrar, org, &[SEQUENCER])
    })?;
    let deposit = symmetric_deposit(SEQUENCER, B256::ZERO);
    let opening = symmetric_opening(&deposit);
    let queued = env.queue_deposit(DepositType::SymmetricDeposit, deposit);

    let output = env.advance_tempo_symmetric(vec![queued], vec![opening])?;
    assert!(output.is_success(), "{output:?}");
    if enforced {
        assert_eq!(env.balance(PATH_USD_ADDRESS, SEQUENCER), U256::ZERO);
        assert_single_bounce_back(&mut env, SYMMETRIC_AMOUNT, BOB);
    } else {
        assert_eq!(
            env.balance(PATH_USD_ADDRESS, SEQUENCER),
            U256::from(SYMMETRIC_AMOUNT)
        );
        assert!(env.pending_withdrawals().is_empty());
    }
    Ok(())
}

#[test_case(|o| SymmetricOpening { recipient: BOB, ..o } ; "other recipient")]
#[test_case(|o| SymmetricOpening { memo: B256::repeat_byte(1), ..o } ; "other memo")]
#[test_case(|o| SymmetricOpening { blind: B256::repeat_byte(1), ..o } ; "other blind")]
#[test_case(|o| SymmetricOpening { opened: false, ..o } ; "unopened with fields set")]
#[test_case(|_| SymmetricOpening { keyVersion: 1, ..Default::default() } ; "unopened with key version")]
fn invalid_symmetric_opening_reverts(
    tamper: fn(SymmetricOpening) -> SymmetricOpening,
) -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    let deposit = symmetric_deposit(SEQUENCER, B256::ZERO);
    let opening = tamper(symmetric_opening(&deposit));
    let queued = env.queue_deposit(DepositType::SymmetricDeposit, deposit);

    let output = env.advance_tempo_symmetric(vec![queued], vec![opening])?;
    assert!(output.is_revert());
    assert_eq!(
        output.bytes,
        IZoneInbox::InvalidSymmetricOpening {}.abi_encode()
    );
    assert_eq!(env.balance(PATH_USD_ADDRESS, SEQUENCER), U256::ZERO);
    Ok(())
}

#[test]
fn symmetric_code_for_another_zone_cannot_be_opened() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    let mut deposit = symmetric_deposit(SEQUENCER, B256::ZERO);
    let other = crate::symmetric_deposit::issue(
        &symmetric_key(),
        symmetric_zone_chain_id() + 1,
        SEQUENCER,
        B256::ZERO,
        &[7; 32],
        B256::ZERO,
    );
    deposit.payload.tag = other.tag;
    let forged = SymmetricOpening {
        opened: true,
        keyVersion: 1,
        blind: other.blind,
        recipient: SEQUENCER,
        memo: B256::ZERO,
    };
    assert_eq!(symmetric_opening(&deposit), SymmetricOpening::default());
    let queued = env.queue_deposit(DepositType::SymmetricDeposit, deposit);

    let output = env.advance_tempo_symmetric(vec![queued], vec![forged])?;
    assert_eq!(
        output.bytes,
        IZoneInbox::InvalidSymmetricOpening {}.abi_encode()
    );
    Ok(())
}

#[test]
fn missing_and_extra_symmetric_openings_revert() -> eyre::Result<()> {
    let deposit = symmetric_deposit(SEQUENCER, B256::ZERO);

    let mut missing = symmetric_env(TempoHardfork::T15)?;
    let queued = missing.queue_deposit(DepositType::SymmetricDeposit, deposit.clone());
    let output = missing.advance_tempo_symmetric(vec![queued], Vec::new())?;
    assert_eq!(
        output.bytes,
        IZoneInbox::MissingSymmetricOpening {}.abi_encode()
    );

    // The legacy overload carries no openings.
    let mut legacy = symmetric_env(TempoHardfork::T15)?;
    let queued = legacy.queue_deposit(DepositType::SymmetricDeposit, deposit);
    let output = legacy.advance_tempo(vec![queued], Vec::new(), Vec::new())?;
    assert_eq!(
        output.bytes,
        IZoneInbox::MissingSymmetricOpening {}.abi_encode()
    );

    let mut extra = symmetric_env(TempoHardfork::T15)?;
    let output = extra.advance_tempo_symmetric(Vec::new(), vec![SymmetricOpening::default()])?;
    assert_eq!(
        output.bytes,
        IZoneInbox::ExtraSymmetricOpening {}.abi_encode()
    );
    Ok(())
}

#[test]
fn symmetric_openings_are_consumed_in_deposit_order() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    let first = symmetric_deposit(SEQUENCER, B256::ZERO);
    let second = SymmetricDeposit {
        tempoRefundRecipient: ALICE,
        ..symmetric_deposit(SEQUENCER, B256::ZERO)
    };
    let opening = symmetric_opening(&first);
    let queued = vec![
        env.queue_deposit(DepositType::SymmetricDeposit, first),
        env.queue_deposit(DepositType::SymmetricDeposit, second),
    ];

    let output = env.advance_tempo_symmetric(queued, vec![opening, SymmetricOpening::default()])?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(
        env.balance(PATH_USD_ADDRESS, SEQUENCER),
        U256::from(SYMMETRIC_AMOUNT)
    );
    assert_single_bounce_back(&mut env, SYMMETRIC_AMOUNT, ALICE);
    Ok(())
}

#[test]
fn symmetric_deposits_are_gated_by_t15() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T14)?;
    let queued = env.queue_deposit(
        DepositType::SymmetricDeposit,
        symmetric_deposit(SEQUENCER, B256::ZERO),
    );
    let output = env.advance_tempo(vec![queued.clone()], Vec::new(), Vec::new())?;
    assert!(output.is_revert());
    assert!(output.bytes.is_empty(), "malformed calldata reverts empty");

    // Any other caller sees the same empty revert it got before the variant existed.
    let calldata = IZoneInbox::advanceTempo_0Call {
        header: Default::default(),
        deposits: vec![queued.clone()],
        decryptions: Vec::new(),
        enabledTokens: Vec::new(),
    }
    .abi_encode();
    let output = env.call(ALICE, ZONE_INBOX_ADDRESS, calldata)?;
    assert!(output.is_revert());
    assert!(output.bytes.is_empty(), "pre-T15 revert data is unchanged");

    let output = env.advance_tempo_symmetric(vec![queued], vec![SymmetricOpening::default()])?;
    assert!(output.is_revert());
    assert_eq!(
        output.bytes,
        UnknownFunctionSelector::new((ADVANCE_TEMPO_SYMMETRIC_SELECTOR.into(),)).abi_encode()
    );
    Ok(())
}

/// Before T11 lenient decoding let a `SymmetricDeposit` entry reach `advance_tempo`, so other
/// callers got `OnlySequencer` and the system call failed decoding the deposit.
#[test]
fn symmetric_deposits_before_t11_keep_legacy_revert_data() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T10)?;
    let queued = env.queue_deposit(
        DepositType::SymmetricDeposit,
        symmetric_deposit(SEQUENCER, B256::ZERO),
    );
    let calldata = IZoneInbox::advanceTempo_0Call {
        header: Default::default(),
        deposits: vec![queued.clone()],
        decryptions: Vec::new(),
        enabledTokens: Vec::new(),
    }
    .abi_encode();
    let output = env.call(ALICE, ZONE_INBOX_ADDRESS, calldata)?;
    assert_eq!(output.bytes, IZoneInbox::OnlySequencer {}.abi_encode());

    let output = env.advance_tempo(vec![queued], Vec::new(), Vec::new())?;
    assert!(output.is_revert());
    Ok(())
}

/// ECIES, symmetric and withdrawal bounce-back entries in one batch consume `decryptions` and
/// `symmetricOpenings` independently, each in deposit order.
#[test]
fn mixed_queue_consumes_decryptions_and_openings_independently() -> eyre::Result<()> {
    let mut env = symmetric_env(TempoHardfork::T15)?;
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let (encrypted, decryption) = encrypted_deposit(&fixture, fixture.to, 900);
    let unopened = SymmetricDeposit {
        tempoRefundRecipient: ALICE,
        ..symmetric_deposit(SEQUENCER, B256::ZERO)
    };
    let opened = symmetric_deposit(SEQUENCER, B256::ZERO);
    let opening = symmetric_opening(&opened);
    let nonce = 7u64;
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, BOB))?;
    let bounce_back = WithdrawalBounceBackDeposit {
        token: PATH_USD_ADDRESS,
        to: Address::left_padding_from(&nonce.to_be_bytes()),
        amount: 321,
    };
    let queued = vec![
        env.queue_deposit(DepositType::SymmetricDeposit, unopened),
        env.queue_deposit(DepositType::WithdrawalBounceBack, bounce_back),
        env.queue_deposit(DepositType::Deposit, encrypted),
        env.queue_deposit(DepositType::SymmetricDeposit, opened),
    ];

    let output = env.advance_tempo_with_openings(
        queued,
        vec![decryption],
        vec![SymmetricOpening::default(), opening],
    )?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::from(321));
    assert_eq!(env.balance(PATH_USD_ADDRESS, fixture.to), U256::from(900));
    assert_eq!(
        env.balance(PATH_USD_ADDRESS, SEQUENCER),
        U256::from(SYMMETRIC_AMOUNT)
    );
    assert_single_bounce_back(&mut env, SYMMETRIC_AMOUNT, ALICE);
    Ok(())
}

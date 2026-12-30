//! Programmatic conformance tests for Solidity and native Rust storage layouts.

use super::artifact;
use tempo_precompiles::{
    test_util::storage_conformance::{
        RustStorageField, RustStorageSlot, assert_foundry_slots, compare_layouts,
        compare_nested_struct_type, compare_struct_members, load_foundry_layout, load_solc_layout,
        panic_layout_mismatch,
    },
    zone_factory::portal,
};
use tempo_precompiles_macros::{
    gen_test_fields_layout as layout_fields, gen_test_fields_struct as struct_fields,
};

fn assert_native_layout(schema: &str, rust: &[RustStorageField]) {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/solidity")
        .join(schema);
    let solidity = load_solc_layout(&path);
    if let Err(errors) = compare_layouts(&solidity, rust) {
        panic_layout_mismatch("Storage layout", errors, &path);
    }
}

#[test]
fn zone_portal_slot_constants_match_solidity() {
    let fields = [
        ("admin", portal::slots::ADMIN),
        (
            "currentDepositQueueHash",
            portal::slots::CURRENT_DEPOSIT_QUEUE_HASH,
        ),
        ("_encryptionKeys", portal::slots::ENCRYPTION_KEYS),
        ("_tokenConfigs", portal::slots::TOKEN_CONFIGS),
        ("role", portal::slots::ROLE),
        ("_isAccessEnforced", portal::slots::IS_ACCESS_ENFORCED),
        ("_isGatewayEnforced", portal::slots::IS_GATEWAY_ENFORCED),
        ("maxTempoGasRate", portal::slots::MAX_TEMPO_GAS_RATE),
        ("pauseExpiry", portal::slots::PAUSE_EXPIRY),
        ("tokenEnablementHash", portal::slots::TOKEN_ENABLEMENT_HASH),
        (
            "abdicationEffectiveAt",
            portal::slots::ABDICATION_EFFECTIVE_AT,
        ),
        ("depositBuckets", portal::slots::DEPOSIT_BUCKETS),
        ("_withdrawalLimits", portal::slots::WITHDRAWAL_LIMITS),
        ("_queuedWithdrawals", portal::slots::QUEUED_WITHDRAWALS),
        ("_issuerActions", portal::slots::ISSUER_ACTIONS),
        ("_issuerPayees", portal::slots::ISSUER_PAYEES),
    ]
    .map(|(name, slot)| RustStorageSlot::new(name, slot));
    let packed = [
        (
            "depositBucketBase",
            portal::slots::DEPOSIT_BUCKET_BASE,
            portal::slots::DEPOSIT_BUCKET_BASE_OFFSET,
        ),
        (
            "nextDepositBucketToPrune",
            portal::slots::NEXT_DEPOSIT_BUCKET_TO_PRUNE,
            portal::slots::NEXT_DEPOSIT_BUCKET_TO_PRUNE_OFFSET,
        ),
        (
            "_identityRegistrar",
            portal::slots::IDENTITY_REGISTRAR,
            portal::slots::IDENTITY_REGISTRAR_OFFSET,
        ),
        (
            "_identityEnforced",
            portal::slots::IDENTITY_ENFORCED,
            portal::slots::IDENTITY_ENFORCED_OFFSET,
        ),
    ]
    .map(|(name, slot, offset)| RustStorageSlot::new(name, slot).with_offset(offset));
    assert_foundry_slots(
        &artifact("ZonePortal"),
        &[&fields[..], &packed[..]].concat(),
    );
}

#[test]
fn zone_portal_withdrawal_limit_structs_match_solidity() {
    let path = artifact("ZonePortal");
    let solidity = load_foundry_layout(&path).expect("ZonePortal artifact");
    let limit = {
        use portal::__packing_portal_withdrawal_limit::*;
        struct_fields!(
            portal::slots::WITHDRAWAL_LIMITS,
            max_amount,
            period,
            available,
            updated_at
        )
    };
    if let Err(errors) = compare_struct_members(&solidity, "_withdrawalLimits", &limit) {
        panic!("WithdrawalLimit layout mismatch:\n{}", errors.join("\n"));
    }
    let record = {
        use portal::__packing_portal_queued_withdrawal::*;
        struct_fields!(
            alloy::primitives::U256::ZERO,
            to,
            fallback_nonce,
            partly_paid,
            sender_tag,
            remaining,
            memo
        )
    };
    if let Err(errors) = compare_nested_struct_type(&solidity, "struct QueuedWithdrawal", &record) {
        panic!("QueuedWithdrawal layout mismatch:\n{}", errors.join("\n"));
    }
}

#[test]
fn zone_portal_issuer_action_structs_match_solidity() {
    let path = artifact("ZonePortal");
    let solidity = load_foundry_layout(&path).expect("ZonePortal artifact");
    let actions = {
        use portal::__packing_portal_issuer_actions::*;
        struct_fields!(
            portal::slots::ISSUER_ACTIONS,
            cancelled,
            payout_token_count,
            is_payout_token
        )
    };
    if let Err(errors) = compare_struct_members(&solidity, "_issuerActions", &actions) {
        panic!("IssuerActions layout mismatch:\n{}", errors.join("\n"));
    }
    let payee = {
        use portal::__packing_portal_issuer_payee::*;
        struct_fields!(alloy::primitives::U256::ZERO, expected, owed)
    };
    if let Err(errors) = compare_nested_struct_type(&solidity, "struct IssuerPayee", &payee) {
        panic!("IssuerPayee layout mismatch:\n{}", errors.join("\n"));
    }
}

#[test]
fn tempo_state_layout_matches_solidity() {
    use zone_precompiles::tempo_state::slots;
    let fields = layout_fields!(tempo_block_hash, tempo_block_number);
    assert_native_layout("tempo_state.sol", &fields);
}

#[test]
fn zone_inbox_layout_matches_solidity() {
    use zone_precompiles::inbox::slots;
    let fields = layout_fields!(
        processed_deposit_queue_hash,
        processed_deposit_number,
        withdrawal_bounce_backs,
        processed_token_enablement_hash
    )
    .into_iter()
    .map(|field| match field.name {
        "withdrawalBounceBacks" => field.solidity_name("_refunds"),
        _ => field,
    })
    .collect::<Vec<_>>();
    assert_native_layout("zone_inbox.sol", &fields);
}

#[test]
fn zone_outbox_layout_matches_solidity() {
    use zone_precompiles::outbox::slots;
    let fields = layout_fields!(
        tempo_gas_rate,
        next_withdrawal_index,
        withdrawal_queue_hash,
        withdrawal_batch_index,
        max_withdrawals_per_block,
        withdrawals_this_block,
        current_block_number,
        last_finalized_timestamp,
        pending_withdrawals,
        last_fallback_nonce,
        fallback_recipients
    )
    .into_iter()
    .map(|field| match field.name {
        "withdrawalQueueHash" => field.solidity_name("_withdrawalQueueHash"),
        "withdrawalBatchIndex" => field.solidity_name("_withdrawalBatchIndex"),
        "withdrawalsThisBlock" => field.solidity_name("_withdrawalsThisBlock"),
        "currentBlockNumber" => field.solidity_name("_currentBlockNumber"),
        "pendingWithdrawals" => field.solidity_name("_pendingWithdrawals"),
        "fallbackRecipients" => field.solidity_name("_zoneFallbackRecipients"),
        _ => field,
    })
    .collect::<Vec<_>>();
    assert_native_layout("zone_outbox.sol", &fields);

    use zone_precompiles::outbox::__packing_pending_withdrawal::*;
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/solidity/zone_outbox.sol");
    let solidity = load_solc_layout(&path);
    let pending = struct_fields!(
        slots::PENDING_WITHDRAWALS,
        token,
        sender,
        tx_hash,
        to,
        amount,
        memo,
        gas_limit,
        fallback_nonce,
        sender_org,
        callback_data,
        reveal_to
    );
    // sender_org shares the gas_limit/fallback_nonce slot, so elements keep their pre-T15 size.
    assert_eq!(SLOT_COUNT, 9, "PendingWithdrawal grew a slot");
    if let Err(errors) = compare_struct_members(&solidity, "_pendingWithdrawals", &pending) {
        panic_layout_mismatch("PendingWithdrawal layout", errors, &path);
    }
}

extern crate std;

use super::*;
use alloc::{format, vec};
use alloy_primitives::{Address, B256, Bytes, U256, address, b256, hex, keccak256};
use alloy_sol_types::{SolCall, SolError, SolEvent, SolValue};
use test_case::test_case;

#[test]
fn test_decryption_data_encoding_uses_trimmed_layout() {
    let shared_secret = B256::repeat_byte(0x11);
    let shared_secret_y_parity = 0x02;
    let proof_s = B256::repeat_byte(0x33);
    let proof_c = B256::repeat_byte(0x44);

    let decryption = DecryptionData {
        sharedSecret: shared_secret,
        sharedSecretYParity: shared_secret_y_parity,
        cpProof: ChaumPedersenProof {
            s: proof_s,
            c: proof_c,
        },
    };

    let encoded = decryption.abi_encode();
    let expected_y_parity_word = B256::with_last_byte(shared_secret_y_parity);

    assert_eq!(
        encoded.len(),
        4 * 32,
        "DecryptionData must encode as four ABI words"
    );
    assert_eq!(
        &encoded[0..32],
        shared_secret.as_slice(),
        "word 0 is sharedSecret"
    );
    assert_eq!(
        &encoded[32..64],
        expected_y_parity_word.as_slice(),
        "word 1 is sharedSecretYParity"
    );
    assert_eq!(&encoded[64..96], proof_s.as_slice(), "word 2 is cpProof.s");
    assert_eq!(&encoded[96..128], proof_c.as_slice(), "word 3 is cpProof.c");
}

#[test]
fn test_sender_tag_matches_plaintext_hash() {
    let sender = Address::with_last_byte(1);
    let tx_hash = B256::repeat_byte(0x22);
    let fallback_nonce = 7u64;
    let plaintext = Withdrawal::authenticated_sender_plaintext(sender, tx_hash);
    let mut tag_preimage = [0u8; 60];
    tag_preimage[..52].copy_from_slice(&plaintext);
    tag_preimage[52..].copy_from_slice(&fallback_nonce.to_be_bytes());

    assert_eq!(&plaintext[..20], sender.as_slice());
    assert_eq!(&plaintext[20..], tx_hash.as_slice());
    assert_eq!(
        Withdrawal::sender_tag(sender, tx_hash, fallback_nonce),
        keccak256(tag_preimage)
    );
}

#[test]
fn test_router_callback_encoding_matches_tuple() {
    let encrypted = DepositPayload {
        ephemeralPubkeyX: B256::repeat_byte(0x22),
        ephemeralPubkeyYParity: 0x02,
        ciphertext: Bytes::from(vec![0xaa, 0xbb, 0xcc, 0xdd]),
        nonce: [0x33; 12].into(),
        tag: [0x44; 16].into(),
    };
    let callback = SwapAndDepositRouterCallback {
        token_out: address!("0x0000000000000000000000000000000000001002"),
        target_portal: address!("0x0000000000000000000000000000000000002002"),
        key_index: U256::from(7),
        encrypted: encrypted.clone(),
        tempo_refund_recipient: address!("0x0000000000000000000000000000000000004002"),
        min_amount_out: 5678,
    };

    let tuple_encoding = (
        callback.token_out,
        callback.target_portal,
        callback.key_index,
        encrypted,
        callback.tempo_refund_recipient,
        callback.min_amount_out,
    )
        .abi_encode_params();

    assert_eq!(callback.abi_encode(), tuple_encoding);
}

/// The portal, the inbox and every node derive the deposit queue from this encoding. The expected
/// hashes come from `cast abi-encode` and `cast keccak`, and the Foundry test
/// `test_enqueueIssuerActions_matchSharedFixture` checks the portal's hashes against the same file.
#[test]
fn test_issuer_action_queue_hashes() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../zones/contracts/test/fixtures/issuerActionHashes.json");
    let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let field = |pointer: &str| fixture.pointer(pointer).unwrap().as_str().unwrap();
    let distribution = Distribution {
        asset: field("/distribution/asset").parse().unwrap(),
        payoutToken: field("/distribution/payoutToken").parse().unwrap(),
        rate: field("/distribution/rate").parse().unwrap(),
        funding: field("/distribution/funding").parse().unwrap(),
        cancelAsset: fixture["distribution"]["cancelAsset"].as_bool().unwrap(),
        refundRecipient: field("/distribution/refundRecipient").parse().unwrap(),
    };
    let forced_withdrawal = ForcedWithdrawal {
        asset: field("/forcedWithdrawal/asset").parse().unwrap(),
        account: field("/forcedWithdrawal/account").parse().unwrap(),
        amount: field("/forcedWithdrawal/amount").parse().unwrap(),
        to: field("/forcedWithdrawal/to").parse().unwrap(),
    };

    let previous_hash = field("/previousHash").parse::<B256>().unwrap();
    let distribution_hash =
        keccak256((DepositType::Distribution, distribution, previous_hash).abi_encode_params());
    assert_eq!(
        distribution_hash,
        field("/distributionHash").parse::<B256>().unwrap()
    );
    assert_eq!(
        keccak256(
            (
                DepositType::ForcedWithdrawal,
                forced_withdrawal,
                distribution_hash
            )
                .abi_encode_params()
        ),
        field("/forcedWithdrawalHash").parse::<B256>().unwrap()
    );
}

#[test]
fn test_portal_issuer_action_ids() {
    assert_eq!(ZonePortal::distributeCall::SELECTOR, hex!("d7074f47"));
    assert_eq!(ZonePortal::forceWithdrawCall::SELECTOR, hex!("5a7b69bb"));
    assert_eq!(ZonePortal::isAssetCancelledCall::SELECTOR, hex!("70c35a66"));
    assert_eq!(
        ZonePortal::claimIssuerPayoutCall::SELECTOR,
        hex!("a482b428")
    );
    assert_eq!(ZonePortal::issuerPayoutsCall::SELECTOR, hex!("2b0cafc4"));

    assert_eq!(ZonePortal::InvalidDistribution::SELECTOR, hex!("68b5c198"));
    assert_eq!(ZonePortal::TooManyPayoutTokens::SELECTOR, hex!("1673adf1"));
    assert_eq!(ZonePortal::AssetCancelled::SELECTOR, hex!("365b823e"));

    assert_eq!(
        ZonePortal::DistributionQueued::SIGNATURE_HASH,
        b256!("0xbba08487b475ce22edfad2642e245bc939b43afeb1e658e26075313fd44362a6")
    );
    assert_eq!(
        ZonePortal::ForcedWithdrawalQueued::SIGNATURE_HASH,
        b256!("0x7a2ae7f2bb252e879f02bef58aba525d831469dd128bedebaddd435631855593")
    );
    assert_eq!(
        ZonePortal::IssuerPayout::SIGNATURE_HASH,
        b256!("0x5eb4315162574c4eaef2872dd56fd577f67655cf454169579b03419a53eba2c1")
    );
    assert_eq!(
        ZonePortal::IssuerPayoutClaimed::SIGNATURE_HASH,
        b256!("0x953401aaf2f84c1749de49a49c994915658d6111dacce5a7179dbab9d1586750")
    );
}

#[test]
fn test_zone_issuer_actions_ids() {
    assert_eq!(
        IZoneIssuerActions::claimDistributionsCall::SELECTOR,
        hex!("60b63648")
    );
    assert_eq!(
        IZoneIssuerActions::pendingDistributionCall::SELECTOR,
        hex!("ef460446")
    );
    assert_eq!(
        IZoneIssuerActions::payoutTokensCall::SELECTOR,
        hex!("1568fa7d")
    );
    assert_eq!(
        IZoneIssuerActions::isAssetCancelledCall::SELECTOR,
        hex!("70c35a66")
    );

    assert_eq!(
        IZoneIssuerActions::AssetCancelled::SELECTOR,
        hex!("365b823e")
    );
    assert_eq!(IZoneIssuerActions::Unauthorized::SELECTOR, hex!("82b42900"));

    assert_eq!(
        IZoneIssuerActions::DistributionApplied::SIGNATURE_HASH,
        b256!("0xe14b59c8571b3fd794975ebec2946a54dbfa1e6842f89593d2d5ce13d7a0298b")
    );
    assert_eq!(
        IZoneIssuerActions::DistributionClaimed::SIGNATURE_HASH,
        b256!("0x025267904e6b39227b4acade1f211af1b05c37f3f345958addcdea3fa49ac1ec")
    );
    assert_eq!(
        IZoneIssuerActions::ForcedWithdrawalApplied::SIGNATURE_HASH,
        b256!("0x08d7e291a987af0ce1c430a42b85bdef3f936801a6251b62294573db74600b73")
    );
}

/// The runtimes installed by the latest hardfork must be what `crates/zones/contracts` compiles
/// to, so a Solidity change can't merge without a runtime constant to ship it. CBOR metadata is
/// ignored, so comment-only edits don't need a new runtime.
///
/// Needs `forge build --skip test` in `crates/zones/contracts`; the Zones Contracts workflow runs
/// it. Point it at the next fork's state once a fork after T17 installs new runtimes.
#[test_case("ZonePortal", ZONE_PORTAL_IMPL_ADDRESS)]
#[test_case("Verifier", ZONE_VERIFIER_ADDRESS)]
#[test_case("ZoneMessenger", ZONE_MESSENGER_ADDRESS)]
#[ignore = "needs forge artifacts from crates/zones/contracts"]
fn latest_zone_runtime_matches_solidity(contract: &str, address: Address) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../zones/contracts/out/{contract}.sol/{contract}.json"
    ));
    let artifact = std::fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "can't read {}: {err}; run `forge build --skip test` in crates/zones/contracts",
            path.display()
        )
    });
    let artifact: serde_json::Value = serde_json::from_slice(&artifact).unwrap();
    let compiled: Bytes = artifact["deployedBytecode"]["object"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let installed = t17_zone_factory_state(Address::ZERO)
        .into_iter()
        .find(|account| account.address == address)
        .unwrap()
        .code;

    assert!(
        without_metadata(&installed) == without_metadata(&compiled),
        "the {contract} runtime installed by T17 doesn't match crates/zones/contracts: \
         regenerate it from the forge artifact or install the new runtime in a new hardfork"
    );
}

/// Strips the CBOR metadata solc appends, `{"ipfs": <sha2-256 multihash>, "solc": <version>}`
/// and its two-byte length, and fails on any other trailer, so bytes appended after the code
/// can't pass as metadata.
fn without_metadata(runtime: &[u8]) -> &[u8] {
    const TRAILER_LEN: usize = 53;
    let Some(code_len) = runtime.len().checked_sub(TRAILER_LEN) else {
        panic!("runtime is shorter than solc's metadata trailer")
    };
    let (code, trailer) = runtime.split_at(code_len);
    let is_solc_metadata = trailer[..10] == *b"\xa2\x64ipfs\x58\x22\x12\x20"
        && trailer[42..48] == *b"\x64solc\x43"
        && trailer[51..] == [0x00, 0x33];
    assert!(
        is_solc_metadata,
        "runtime doesn't end in solc's ipfs and version metadata"
    );
    code
}

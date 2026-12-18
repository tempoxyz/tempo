//! Configurable account types of published `tempo-primitives`, exercised through their public API.

use alloy_primitives::{Address, B256, Bytes, Signature, U256, address, b256, keccak256};
use alloy_rlp::{Decodable, Encodable, Error as RlpError, Header, decode_exact};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use p256::{
    ecdsa::{
        Signature as P256Signature, SigningKey as P256SigningKey, signature::hazmat::PrehashSigner,
    },
    elliptic_curve::rand_core::OsRng,
};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use tempo_primitives::transaction::{
    AccountSignature, CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN, CONFIGURABLE_ACCOUNT_DOMAIN,
    CONFIGURABLE_ACCOUNT_SIGNATURE_DOMAIN, ConfigurableAccountConfig,
    ConfigurableAccountConfigError, ConfigurableAccountOwner, ConfigurableAccountQuorumError,
    ConfigurableAccountSignature, ConfigurableAccountSignatureError, ConfigurableAccountStateError,
    ConfigurableAccountWeightAccumulator, KeychainSignature,
    MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES, MAX_CONFIGURABLE_ACCOUNT_OWNERS,
    MAX_CONFIGURABLE_ACCOUNT_SIGNATURES, PrimitiveSignature, SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT,
    SignatureType, TempoSignature, configurable_account_digest, derive_p256_address,
    tt_signature::{
        P256SignatureWithPreHash, SIGNATURE_TYPE_KEYCHAIN, SIGNATURE_TYPE_KEYCHAIN_V2,
        SIGNATURE_TYPE_WEBAUTHN, WebAuthnSignature, normalize_p256_s,
    },
};
use test_case::test_case;

use Approval::{HighOwner, LowOwner, Outsider, Unrecoverable};

type ConfigErr = ConfigurableAccountConfigError;
type QuorumErr = ConfigurableAccountQuorumError;

/// `indexed_owner(1)`, the lower of two owners whose order a test sets.
const LOW: Address = Address::with_last_byte(1);
/// `indexed_owner(2)`, the higher of two owners whose order a test sets.
const HIGH: Address = Address::with_last_byte(2);
/// `indexed_owner(0x10)`, an account whose config may name it as an owner.
const ACCOUNT: Address = Address::with_last_byte(0x10);

/// An encoding that configurable account signature decoding rejects, with the error it reports.
struct MalformedEncoding {
    case: &'static str,
    encoded: Vec<u8>,
    error: RlpError,
}

/// An owner approval of a two-owner config, by its signer.
#[derive(Clone, Copy, Debug)]
enum Approval {
    LowOwner,
    HighOwner,
    Outsider,
    Unrecoverable,
}

/// A zero-salt config holding the `(owner, weight)` entries in the order given.
fn configurable_account_config(
    version: u64,
    threshold: u8,
    owners: &[(Address, u8)],
) -> ConfigurableAccountConfig {
    ConfigurableAccountConfig {
        salt: B256::ZERO,
        version,
        threshold,
        owners: owners
            .iter()
            .map(|&(owner, weight)| ConfigurableAccountOwner { owner, weight })
            .collect(),
    }
}

fn current_config(owner: Address) -> ConfigurableAccountConfig {
    configurable_account_config(1, 1, &[(owner, 1)])
}

fn indexed_owner(index: u16) -> Address {
    Address::left_padding_from(&index.to_be_bytes())
}

/// `count` ascending owners of equal weight.
fn indexed_owners(count: usize, weight: u8) -> Vec<(Address, u8)> {
    (1..=u16::try_from(count).unwrap())
        .map(|index| (indexed_owner(index), weight))
        .collect()
}

/// A secp256k1 owner approval with fixed scalars: decoding checks its shape, not its signer.
fn owner_approval() -> PrimitiveSignature {
    PrimitiveSignature::Secp256k1(Signature::new(U256::ONE, U256::from(2), false))
}

/// The bytes of an all-zero WebAuthn owner approval `encoded_len` bytes long: the type byte,
/// then the authenticator data and four 32-byte fields.
fn webauthn_approval_bytes(encoded_len: usize) -> Vec<u8> {
    [vec![SIGNATURE_TYPE_WEBAUTHN], vec![0; encoded_len - 1]].concat()
}

/// The WebAuthn owner approval decoded from [`webauthn_approval_bytes`]; decoding accepts
/// lengths up to the size cap.
fn webauthn_approval(encoded_len: usize) -> PrimitiveSignature {
    PrimitiveSignature::from_bytes(&webauthn_approval_bytes(encoded_len)).unwrap()
}

fn encoded_configurable_account_signature(
    account: Address,
    config: &ConfigurableAccountConfig,
    signatures: Vec<Vec<u8>>,
) -> Vec<u8> {
    let signatures = signatures.into_iter().map(Bytes::from).collect::<Vec<_>>();
    let payload_length = account.length() + config.length() + signatures.length();
    let mut encoded = Vec::new();
    Header {
        list: true,
        payload_length,
    }
    .encode(&mut encoded);
    account.encode(&mut encoded);
    config.encode(&mut encoded);
    signatures.encode(&mut encoded);
    encoded
}

/// Builds `levels` of nested current-configuration configurable account signatures, where the
/// innermost approval is primitive and each outer level has a single nested configurable account
/// owner.
fn nested_configurable_account_encoding(levels: usize) -> Vec<u8> {
    let mut current = encoded_configurable_account_signature(
        indexed_owner(100),
        &current_config(indexed_owner(200)),
        vec![owner_approval().to_bytes().to_vec()],
    );
    for level in 1..u16::try_from(levels).unwrap() {
        let mut nested_approval = vec![SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT];
        nested_approval.extend_from_slice(&current);
        current = encoded_configurable_account_signature(
            indexed_owner(100 + level),
            &current_config(indexed_owner(200 + level)),
            vec![nested_approval],
        );
    }
    current
}

/// The error decoding reports for an encoding that breaks `rule`: the rule's message.
fn decode_error(rule: ConfigurableAccountSignatureError) -> RlpError {
    // `RlpError::Custom` holds a `&'static str`, which a variant gives only through `Display`.
    RlpError::Custom(Box::leak(rule.to_string().into_boxed_str()))
}

fn malformed_configurable_account_encodings() -> Vec<MalformedEncoding> {
    let account = indexed_owner(1);
    let config = current_config(indexed_owner(2));
    let approval = owner_approval().to_bytes().to_vec();
    // A nested configurable account or keychain approval carries a type byte no primitive
    // signature has.
    let unknown_type = RlpError::Custom("Unknown signature type identifier");
    let keychain_owner = |keychain: KeychainSignature| {
        encoded_configurable_account_signature(
            account,
            &config,
            vec![TempoSignature::Keychain(keychain).to_bytes().to_vec()],
        )
    };
    vec![
        MalformedEncoding {
            case: "a nested configurable account owner",
            encoded: nested_configurable_account_encoding(2),
            error: unknown_type,
        },
        MalformedEncoding {
            case: "two levels of nested configurable account owners",
            encoded: nested_configurable_account_encoding(3),
            error: unknown_type,
        },
        MalformedEncoding {
            case: "4096 levels of nested configurable account owners",
            encoded: nested_configurable_account_encoding(4096),
            error: unknown_type,
        },
        MalformedEncoding {
            case: "a keychain owner",
            encoded: keychain_owner(KeychainSignature::new(indexed_owner(2), owner_approval())),
            error: unknown_type,
        },
        MalformedEncoding {
            case: "a v1 keychain owner",
            encoded: keychain_owner(KeychainSignature::new_v1(
                indexed_owner(2),
                owner_approval(),
            )),
            error: unknown_type,
        },
        MalformedEncoding {
            case: "an invalid config",
            encoded: encoded_configurable_account_signature(
                account,
                &configurable_account_config(0, 0, &[]),
                vec![approval.clone()],
            ),
            error: decode_error(ConfigurableAccountSignatureError::InvalidConfig(
                ConfigurableAccountConfigError::EmptyOwners,
            )),
        },
        MalformedEncoding {
            case: "more owners than the cap",
            encoded: encoded_configurable_account_signature(
                account,
                &configurable_account_config(
                    0,
                    8,
                    &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_OWNERS + 1, 1),
                ),
                vec![approval.clone()],
            ),
            error: decode_error(ConfigurableAccountSignatureError::InvalidConfig(
                ConfigurableAccountConfigError::TooManyOwners,
            )),
        },
        MalformedEncoding {
            case: "more approvals than the cap",
            encoded: encoded_configurable_account_signature(
                account,
                &config,
                vec![approval; MAX_CONFIGURABLE_ACCOUNT_SIGNATURES + 1],
            ),
            error: decode_error(ConfigurableAccountSignatureError::TooManySignatures),
        },
        // The primitive decoder bounds a WebAuthn approval to the owner size cap.
        MalformedEncoding {
            case: "an approval over the size cap",
            encoded: encoded_configurable_account_signature(
                account,
                &config,
                vec![webauthn_approval_bytes(
                    MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES + 1,
                )],
            ),
            error: RlpError::Custom("Invalid WebAuthn signature length"),
        },
    ]
}

/// Owner-approval bytes of every primitive shape, accepted ones (with the non-canonical
/// secp256k1 parity bytes and P256 pre-hash flags that decoding normalizes) and arbitrary ones.
fn owner_approval_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        (
            prop::collection::vec(any::<u8>(), 64),
            prop::sample::select(vec![0u8, 1, 27, 28]),
        )
            .prop_map(|(scalars, parity)| [scalars, vec![parity]].concat()),
        prop::collection::vec(any::<u8>(), 129).prop_map(|fields| [vec![0x01], fields].concat()),
        prop::collection::vec(any::<u8>(), 128..=192)
            .prop_map(|fields| [vec![0x02], fields].concat()),
        prop::collection::vec(any::<u8>(), 0..=192),
        // SLH-DSA and ML-DSA: valid and off-by-one lengths.
        prop::collection::vec(any::<u8>(), 7_887..=7_889)
            .prop_map(|fields| [vec![0x06], fields].concat()),
        prop::collection::vec(any::<u8>(), 5_260..=5_262)
            .prop_map(|fields| [vec![0x0a], fields].concat()),
    ]
}

/// Decodes one RLP owner approval the way a configurable account signature does.
fn decode_owner_approval(approval: &[u8]) -> Result<PrimitiveSignature, RlpError> {
    let encoded = alloy_rlp::encode(approval);
    let mut buf = encoded.as_slice();
    let bytes = Header::decode_bytes(&mut buf, false)?;
    PrimitiveSignature::from_bytes(bytes).map_err(RlpError::Custom)
}

#[cfg(feature = "arbitrary")]
#[test]
fn arbitrary_bounded_approvals() {
    use arbitrary::{Arbitrary, Unstructured};

    let mut primitive_types = [false; 5];
    let mut approval_counts = [false; MAX_CONFIGURABLE_ACCOUNT_SIGNATURES];
    let mut saw_max_webauthn = false;
    // 0xab repeated 10,000 times previously produced an oversized WebAuthn approval.
    for size in [0, 1, 256, 10_000] {
        for byte in 0..=u8::MAX {
            let input = vec![byte; size];
            let signature =
                ConfigurableAccountSignature::arbitrary(&mut Unstructured::new(&input)).unwrap();
            approval_counts[signature.signatures().len() - 1] = true;
            for approval in signature.signatures() {
                if !matches!(
                    approval,
                    PrimitiveSignature::SlhDsa128s(_) | PrimitiveSignature::MlDsa65(_)
                ) {
                    assert!(
                        approval.encoded_length() <= MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES
                    );
                }
                match approval {
                    PrimitiveSignature::Secp256k1(_) => primitive_types[0] = true,
                    PrimitiveSignature::P256(_) => primitive_types[1] = true,
                    PrimitiveSignature::WebAuthn(_) => {
                        primitive_types[2] = true;
                        saw_max_webauthn |= approval.encoded_length()
                            == MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES;
                    }
                    PrimitiveSignature::SlhDsa128s(_) => primitive_types[3] = true,
                    PrimitiveSignature::MlDsa65(_) => primitive_types[4] = true,
                }
            }
            let bytes = alloy_rlp::encode(&signature);
            assert_eq!(
                ConfigurableAccountSignature::decode(&mut bytes.as_slice()).unwrap(),
                signature
            );
        }
    }
    assert!(primitive_types.into_iter().all(|seen| seen));
    assert!(approval_counts.into_iter().all(|seen| seen));
    assert!(saw_max_webauthn);
}

/// Nine owners of weight 30 but one of weight 1: the eight heaviest reach 240, of 241.
fn one_light_owner(index: usize) -> Vec<(Address, u8)> {
    let mut owners = indexed_owners(MAX_CONFIGURABLE_ACCOUNT_SIGNATURES + 1, 30);
    owners[index].1 = 1;
    owners
}

#[test_case(0, &[] => Err(ConfigErr::EmptyOwners))]
// More owners than the cap, before the threshold.
#[test_case(0, &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_OWNERS + 1, 1) => Err(ConfigErr::TooManyOwners))]
#[test_case(8, &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_OWNERS, 1) => Ok(48))]
#[test_case(0, &[(Address::ZERO, 0)] => Err(ConfigErr::ZeroThreshold))]
#[test_case(1, &[(LOW, 0), (Address::ZERO, 1)] => Err(ConfigErr::ZeroOwner))]
#[test_case(1, &[(LOW, 1), (HIGH, 0)] => Err(ConfigErr::ZeroWeight))]
#[test_case(1, &[(HIGH, 1), (LOW, 0)] => Err(ConfigErr::ZeroWeight))]
#[test_case(1, &[(LOW, 1), (LOW, 1)] => Err(ConfigErr::DuplicateOwner))]
#[test_case(1, &[(LOW, 1), (HIGH, 1), (LOW, 1)] => Err(ConfigErr::DuplicateOwner))]
#[test_case(1, &[(HIGH, 128), (LOW, 128)] => Err(ConfigErr::OwnersNotAscending))]
#[test_case(2, &[(LOW, 1), (HIGH, 2)] => Ok(3))]
#[test_case(u8::MAX, &[(LOW, u8::MAX)] => Ok(u8::MAX))]
// A weight total past u8::MAX, before reachability: the eight heaviest of nine owners of weight
// 29 cannot reach the threshold either.
#[test_case(u8::MAX, &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_SIGNATURES + 1, 29) => Err(ConfigErr::TotalWeightExceedsMax))]
#[test_case(240, &one_light_owner(0) => Ok(241))]
#[test_case(240, &one_light_owner(4) => Ok(241))]
#[test_case(240, &one_light_owner(MAX_CONFIGURABLE_ACCOUNT_SIGNATURES) => Ok(241))]
#[test_case(241, &one_light_owner(0) => Err(ConfigErr::ThresholdExceedsWeight))]
fn config_validation_reports_the_first_broken_rule(
    threshold: u8,
    owners: &[(Address, u8)],
) -> Result<u8, ConfigurableAccountConfigError> {
    let config = configurable_account_config(0, threshold, owners);
    let validated = config.validate();
    // Deriving the account and committing to the config validate it first.
    assert_eq!(config.derive_account().err(), validated.err());
    assert_eq!(config.commitment().err(), validated.err());
    validated
}

#[test_case(0, &[(ACCOUNT, 1)] => Err(ConfigErr::AccountIsOwner))]
#[test_case(0, &[(ACCOUNT, 0)] => Err(ConfigErr::AccountIsOwner))]
#[test_case(0, &[(HIGH, 0), (ACCOUNT, 1)] => Err(ConfigErr::AccountIsOwner))]
#[test_case(1, &[(ACCOUNT, 1)] => Ok(1))]
#[test_case(u64::MAX, &[(ACCOUNT, 1)] => Ok(1))]
fn config_validation_for_its_account_rejects_only_initial_self_ownership(
    version: u64,
    owners: &[(Address, u8)],
) -> Result<u8, ConfigurableAccountConfigError> {
    configurable_account_config(version, 1, owners).validate_for_account(ACCOUNT)
}

#[test]
fn configurable_account_signature_construction_reports_the_first_broken_rule() {
    let account = Address::repeat_byte(0x11);
    let config = current_config(indexed_owner(2));
    let empty_config = configurable_account_config(0, 0, &[]);
    let largest = webauthn_approval(MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES);
    assert_eq!(
        largest.encoded_length(),
        MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES
    );

    struct ConstructionCase {
        case: &'static str,
        account: Address,
        config: ConfigurableAccountConfig,
        approvals: Vec<PrimitiveSignature>,
        expected: Result<(), ConfigurableAccountSignatureError>,
    }

    for ConstructionCase {
        case,
        account,
        config,
        approvals,
        expected,
    } in [
        ConstructionCase {
            case: "a zero account, before the config and the approvals",
            account: Address::ZERO,
            config: empty_config.clone(),
            approvals: Vec::new(),
            expected: Err(ConfigurableAccountSignatureError::ZeroAccount),
        },
        ConstructionCase {
            case: "an invalid config, before the approvals",
            account,
            config: empty_config,
            approvals: Vec::new(),
            expected: Err(ConfigurableAccountSignatureError::InvalidConfig(
                ConfigurableAccountConfigError::EmptyOwners,
            )),
        },
        ConstructionCase {
            case: "initial self-ownership of the named account",
            account,
            config: configurable_account_config(0, 1, &[(account, 1)]),
            approvals: vec![owner_approval()],
            expected: Err(ConfigurableAccountSignatureError::InvalidConfig(
                ConfigurableAccountConfigError::AccountIsOwner,
            )),
        },
        ConstructionCase {
            case: "no approvals",
            account,
            config: config.clone(),
            approvals: Vec::new(),
            expected: Err(ConfigurableAccountSignatureError::EmptySignatures),
        },
        ConstructionCase {
            case: "more approvals than the cap",
            account,
            config: config.clone(),
            approvals: vec![largest.clone(); MAX_CONFIGURABLE_ACCOUNT_SIGNATURES + 1],
            expected: Err(ConfigurableAccountSignatureError::TooManySignatures),
        },
        ConstructionCase {
            case: "as many approvals of the largest size as the caps allow",
            account,
            config,
            approvals: vec![largest; MAX_CONFIGURABLE_ACCOUNT_SIGNATURES],
            expected: Ok(()),
        },
    ] {
        assert_eq!(
            ConfigurableAccountSignature::try_new(account, config, approvals.clone())
                .map(|signature| signature.signatures().to_vec()),
            expected.map(|()| approvals),
            "{case}"
        );
    }
}

/// Precompile helpers charge each approval's base verification gas only: their input cost
/// already covers WebAuthn data, as it does SLH-DSA encodings.
#[test]
fn precompile_verification_gas_excludes_approval_calldata() {
    let webauthn = webauthn_approval(MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES);
    let signature = ConfigurableAccountSignature::try_new(
        Address::repeat_byte(0x11),
        current_config(indexed_owner(2)),
        vec![owner_approval(), webauthn.clone()],
    )
    .unwrap();
    assert!(webauthn.verification_gas() > webauthn.base_verification_gas());
    assert_eq!(
        signature.verification_gas().unwrap() - signature.precompile_verification_gas().unwrap(),
        webauthn.verification_gas() - webauthn.base_verification_gas()
    );
}

#[test]
fn configurable_account_signature_rlp_roundtrips_and_rejects_malformed_encodings() {
    let account = Address::repeat_byte(0x11);
    let config = current_config(indexed_owner(2));
    let approvals = vec![
        owner_approval(),
        webauthn_approval(MAX_CONFIGURABLE_ACCOUNT_OWNER_SIGNATURE_BYTES),
    ];
    let signature =
        ConfigurableAccountSignature::try_new(account, config.clone(), approvals.clone()).unwrap();

    // The wire form is the account, the complete config and each approval's bytes, in order.
    let encoded = alloy_rlp::encode(&signature);
    assert_eq!(
        encoded,
        encoded_configurable_account_signature(
            account,
            &config,
            approvals
                .iter()
                .map(|approval| approval.to_bytes().to_vec())
                .collect(),
        )
    );
    assert_eq!(
        decode_exact::<ConfigurableAccountSignature>(&encoded),
        Ok(signature)
    );

    for MalformedEncoding {
        case,
        encoded,
        error,
    } in malformed_configurable_account_encodings()
    {
        assert_eq!(
            ConfigurableAccountSignature::decode(&mut encoded.as_slice()),
            Err(error),
            "{case}"
        );
    }
}

#[test]
fn sixty_five_byte_owners_remain_untyped() {
    for first in [0x03, 0x04, 0x05] {
        let mut primitive = owner_approval().to_bytes().to_vec();
        primitive[0] = first;
        let expected =
            PrimitiveSignature::Secp256k1(Signature::try_from(primitive.as_slice()).unwrap());
        let encoded = encoded_configurable_account_signature(
            indexed_owner(1),
            &current_config(indexed_owner(2)),
            vec![primitive],
        );
        let decoded = ConfigurableAccountSignature::decode(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded.signatures(), [expected]);
    }
}

#[test]
fn signature_bytes_dispatch_on_length_then_type_byte() {
    let too_short = "Signature data too short: expected type identifier + signature data";
    for first in [
        SIGNATURE_TYPE_KEYCHAIN,
        SIGNATURE_TYPE_KEYCHAIN_V2,
        SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT,
    ] {
        assert_eq!(TempoSignature::from_bytes(&[first]), Err(too_short));
        assert_eq!(
            decode_exact::<AccountSignature>(alloy_rlp::encode(Bytes::from(vec![first]))),
            Err(RlpError::Custom(too_short))
        );
        let lone_inner = [
            &[SIGNATURE_TYPE_KEYCHAIN_V2][..],
            indexed_owner(3).as_slice(),
            &[first],
        ]
        .concat();
        assert_eq!(TempoSignature::from_bytes(&lone_inner), Err(too_short));

        let mut untyped = owner_approval().to_bytes().to_vec();
        untyped[0] = first;
        assert_eq!(
            TempoSignature::from_bytes(&untyped),
            Ok(TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                Signature::try_from(untyped.as_slice()).unwrap()
            )))
        );
    }

    assert_eq!(
        TempoSignature::from_bytes(&[SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT, 0xff, 0xff]),
        Err("Invalid configurable account signature RLP")
    );
}

#[test]
fn configurable_account_v1_hash_domains() {
    use tempo_primitives::transaction::{
        CONFIGURABLE_ACCOUNT_CONFIG_V1_DOMAIN, CONFIGURABLE_ACCOUNT_V1_DOMAIN,
        configurable_account_address_v1, configurable_account_commitment_v1,
    };

    assert!(!CONFIGURABLE_ACCOUNT_V1_DOMAIN.starts_with(CONFIGURABLE_ACCOUNT_DOMAIN));
    assert!(!CONFIGURABLE_ACCOUNT_CONFIG_V1_DOMAIN.starts_with(CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN));

    let owners = [(B256::repeat_byte(0x11), 1)];
    assert_eq!(
        configurable_account_address_v1(B256::ZERO, 1, &owners),
        Ok(address!("e6091e72b53b08537c3668bfa1c023f4bb9c80e6"))
    );
    assert_eq!(
        configurable_account_commitment_v1(B256::ZERO, 0, 1, &owners),
        Ok(b256!(
            "a2c3502b76a66ccfa36acd7c2373991775b1500f11e6a0dbdd8ee87aa7a387e3"
        ))
    );
    assert_eq!(
        configurable_account_commitment_v1(B256::ZERO, 0x0102030405060708, 1, &owners),
        Ok(b256!(
            "1c64d7542c55cdbe83c5a4a5564a39c5a7e1178909cca2171810f305ad3b397c"
        ))
    );
    assert_eq!(
        configurable_account_address_v1(
            B256::ZERO,
            1,
            &[owners[0]; MAX_CONFIGURABLE_ACCOUNT_OWNERS + 1]
        ),
        Err(ConfigurableAccountConfigError::TooManyOwners)
    );
}

#[test]
fn configurable_account_hashes_follow_vectors_and_documented_layout() {
    let inner_digest = B256::repeat_byte(0x42);

    // Vectors over one owner of weight 1 at threshold 1, independently reproduced with raw
    // keccak.
    let owner = Address::repeat_byte(0x11);
    let initial = configurable_account_config(0, 1, &[(owner, 1)]);
    assert_eq!(
        initial.account_preimage().map(keccak256),
        Ok(b256!(
            "641ad6eccc3adf35fac828d5cbb727e2489c904a905420e794e8275b6150bfe1"
        ))
    );
    assert_eq!(
        initial.derive_account(),
        Ok(address!("cbb727e2489c904a905420e794e8275b6150bfe1"))
    );
    assert_eq!(
        initial.commitment(),
        Ok(b256!(
            "79cc3a5fcbe18cb8cbbd2b41393750ccf3bbc20533a846755767fa10068ae01d"
        ))
    );
    let digest_account = address!("91847576f406d0842ad7c1a0c97c22a122e64278");
    assert_eq!(
        configurable_account_digest(inner_digest, digest_account, 0),
        b256!("e6fa513b5ab32da6f116443f13191096bce77b4850f4d51f3aa436fa7650c964")
    );
    let current = ConfigurableAccountSignature::try_new(
        digest_account,
        current_config(owner),
        vec![owner_approval()],
    )
    .unwrap();
    assert_eq!(
        current.digest(inner_digest),
        b256!("285c850cb2803beb10f2f212dac73784a1a03b3991ba79081b24bfa91beb9182")
    );
    assert_eq!(
        current.config_commitment(),
        b256!("ee570a0f26f17b41cdf0952a04ee01ea23495b0c0a59f9c904b0d60cb76453c3")
    );
    // The most owners, each of weight 1, at threshold 8, reproduced the same way.
    assert_eq!(
        configurable_account_config(0, 8, &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_OWNERS, 1))
            .derive_account(),
        Ok(address!("9859f0316567499ebcd81d3417c0622999d7179f"))
    );

    // The documented preimage layouts, built by hand.
    let owners = [(indexed_owner(1), 2), (indexed_owner(2), 3)];
    let mut config = configurable_account_config(9, 4, &owners);
    config.salt = B256::repeat_byte(0x07);
    let mut owner_set = vec![4, 2];
    for (owner, weight) in owners {
        owner_set.extend_from_slice(owner.as_slice());
        owner_set.push(weight);
    }

    let account_preimage = [
        CONFIGURABLE_ACCOUNT_DOMAIN,
        config.salt.as_slice(),
        owner_set.as_slice(),
    ]
    .concat();
    assert_eq!(config.account_preimage(), Ok(account_preimage.clone()));
    assert_eq!(config.account_preimage_len(), account_preimage.len());

    let commitment_preimage = [
        CONFIGURABLE_ACCOUNT_CONFIG_DOMAIN,
        config.salt.as_slice(),
        &config.version.to_be_bytes(),
        owner_set.as_slice(),
    ]
    .concat();
    assert_eq!(
        config.commitment_preimage(),
        Ok(commitment_preimage.clone())
    );
    assert_eq!(config.commitment_preimage_len(), commitment_preimage.len());
    assert_eq!(config.commitment(), Ok(keccak256(&commitment_preimage)));

    let account = Address::from_word(keccak256(&account_preimage));
    assert_eq!(config.derive_account(), Ok(account));

    let digest_preimage = [
        CONFIGURABLE_ACCOUNT_SIGNATURE_DOMAIN,
        inner_digest.as_slice(),
        account.as_slice(),
        &config.version.to_be_bytes(),
    ]
    .concat();
    assert_eq!(
        configurable_account_digest(inner_digest, account, config.version),
        keccak256(digest_preimage)
    );

    // An owner approval cannot replay across accounts that share owners, or across versions.
    let mut resalted = config.clone();
    resalted.salt = B256::repeat_byte(0x08);
    let resalted_account = resalted.derive_account().unwrap();
    assert_ne!(resalted_account, account, "the salt sets the account");
    assert_ne!(
        configurable_account_digest(inner_digest, resalted_account, config.version),
        configurable_account_digest(inner_digest, account, config.version),
        "the account sets the digest"
    );
    assert_ne!(
        configurable_account_digest(inner_digest, account, config.version + 1),
        configurable_account_digest(inner_digest, account, config.version),
        "the version sets the digest"
    );

    // Each preimage bounds the owner count on its own.
    let oversized = configurable_account_config(
        0,
        1,
        &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_OWNERS + 1, 1),
    );
    assert_eq!(
        oversized.account_preimage(),
        Err(ConfigurableAccountConfigError::TooManyOwners)
    );
    assert_eq!(
        oversized.commitment_preimage(),
        Err(ConfigurableAccountConfigError::TooManyOwners)
    );
}

#[test]
fn configurable_account_config_reads_owner_weights() {
    let [first, second, third] = [1, 2, 3].map(indexed_owner);
    let config = configurable_account_config(0, 4, &[(first, 1), (second, 3), (third, 2)]);
    assert_eq!(
        [first, second, third, indexed_owner(4)].map(|owner| config.owner_weight(owner)),
        [Some(1), Some(3), Some(2), None]
    );
}

#[test_case(0, &[] => Err(QuorumErr::ZeroThreshold))]
#[test_case(1, &[] => Err(QuorumErr::EmptySignatures))]
// A signer of zero weight reads as outside the owner set.
#[test_case(2, &[(LOW, 0)] => Err(QuorumErr::SignerNotOwner))]
#[test_case(2, &[(LOW, 1), (LOW, 1)] => Err(QuorumErr::SignersNotAscending))]
#[test_case(4, &[(HIGH, 3), (LOW, 1)] => Err(QuorumErr::SignersNotAscending))]
// More approvals than the cap below quorum, before ordering.
#[test_case(u8::MAX, &[indexed_owners(MAX_CONFIGURABLE_ACCOUNT_SIGNATURES, 1), vec![(LOW, 1)]].concat() => Err(QuorumErr::TooManySignatures))]
#[test_case(u8::try_from(MAX_CONFIGURABLE_ACCOUNT_SIGNATURES).unwrap(), &indexed_owners(MAX_CONFIGURABLE_ACCOUNT_SIGNATURES, 1) => Ok(()))]
#[test_case(1, &[(LOW, 1), (HIGH, 3)] => Err(QuorumErr::ExcessSignatures))]
// An approval after quorum, before its entry is checked.
#[test_case(1, &[(LOW, 1), (Address::ZERO, 0)] => Err(QuorumErr::ExcessSignatures))]
#[test_case(3, &[(LOW, 1), (HIGH, 3)] => Err(QuorumErr::ExcessSignatures))]
// A middle approval the quorum does not need.
#[test_case(4, &[(LOW, 2), (HIGH, 1), (indexed_owner(3), 2)] => Err(QuorumErr::ExcessSignatures))]
#[test_case(4, &[(HIGH, 3)] => Err(QuorumErr::WeightBelowThreshold))]
#[test_case(4, &[(LOW, 1), (HIGH, 3)] => Ok(()))]
fn configurable_account_quorum_reports_the_first_broken_rule(
    threshold: u8,
    approvals: &[(Address, u8)],
) -> Result<(), ConfigurableAccountQuorumError> {
    // Records each recovered owner with its configured weight, in order.
    let mut accumulator = ConfigurableAccountWeightAccumulator::new(threshold)?;
    for &(owner, weight) in approvals {
        accumulator.record_owner(owner, weight)?;
    }
    accumulator.finish()
}

#[test_case(2, &[LowOwner, HighOwner] => Ok(()))]
#[test_case(2, &[LowOwner] => Err(QuorumErr::WeightBelowThreshold))]
#[test_case(2, &[HighOwner, LowOwner] => Err(QuorumErr::SignersNotAscending))]
#[test_case(2, &[LowOwner, Unrecoverable] => Err(QuorumErr::OwnerSignatureRecoveryFailed { approval_index: 1 }))]
#[test_case(2, &[Outsider, HighOwner] => Err(QuorumErr::SignerNotOwner))]
#[test_case(1, &[LowOwner, HighOwner] => Err(QuorumErr::ExcessSignatures))]
fn configurable_account_approvals_report_the_first_broken_rule(
    threshold: u8,
    approvals: &[Approval],
) -> Result<(), ConfigurableAccountQuorumError> {
    let [first, second, outsider] = [1, 2, 3].map(|seed| {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(seed)).expect("nonzero scalar is a key")
    });
    let mut owners = [first.address(), second.address()];
    owners.sort();
    let config = configurable_account_config(0, 2, &owners.map(|owner| (owner, 1)));
    let account = config.derive_account().unwrap();
    let inner_digest = B256::repeat_byte(0x42);
    let digest = configurable_account_digest(inner_digest, account, config.version);
    let approve = |signer: &PrivateKeySigner| {
        PrimitiveSignature::Secp256k1(signer.sign_hash_sync(&digest).unwrap())
    };
    let [low, high] = owners.map(|owner| {
        approve(if owner == first.address() {
            &first
        } else {
            &second
        })
    });
    let approvals = approvals
        .iter()
        .map(|approval| match approval {
            LowOwner => low.clone(),
            HighOwner => high.clone(),
            Outsider => approve(&outsider),
            Unrecoverable => {
                PrimitiveSignature::Secp256k1(Signature::new(U256::ZERO, U256::ZERO, false))
            }
        })
        .collect();
    let signature = ConfigurableAccountSignature::try_new(
        account,
        configurable_account_config(config.version, threshold, &owners.map(|owner| (owner, 1))),
        approvals,
    )
    .unwrap();
    signature.verify_approvals(inner_digest)
}

#[test]
fn configurable_account_commitment_reports_the_first_broken_rule() {
    let owners = [(indexed_owner(1), 1)];
    let account = configurable_account_config(0, 1, &owners)
        .derive_account()
        .unwrap();
    let other_account = Address::repeat_byte(0x98);
    let signature = |account: Address, version: u64| {
        ConfigurableAccountSignature::try_new(
            account,
            configurable_account_config(version, 1, &owners),
            vec![owner_approval()],
        )
        .unwrap()
    };
    let [initial_commitment, current_commitment] =
        [0, 1].map(|version| signature(account, version).config_commitment());

    struct CommitmentCase {
        case: &'static str,
        version: u64,
        stored: B256,
        account: Address,
        expected: Result<(), ConfigurableAccountStateError>,
    }

    for CommitmentCase {
        case,
        version,
        stored,
        account,
        expected,
    } in [
        CommitmentCase {
            case: "a stored commitment equal to the witness",
            version: 1,
            stored: current_commitment,
            account,
            expected: Ok(()),
        },
        CommitmentCase {
            case: "a stored commitment differing from the witness",
            version: 1,
            stored: initial_commitment,
            account,
            expected: Err(ConfigurableAccountStateError::CommitmentMismatch {
                expected: initial_commitment,
                actual: current_commitment,
            }),
        },
        CommitmentCase {
            case: "first use of the derived account",
            version: 0,
            stored: B256::ZERO,
            account,
            expected: Ok(()),
        },
        CommitmentCase {
            case: "first use at a version above zero",
            version: 1,
            stored: B256::ZERO,
            account,
            expected: Err(ConfigurableAccountStateError::UnregisteredVersion { actual: 1 }),
        },
        CommitmentCase {
            case: "first use of an account other than the derived one",
            version: 0,
            stored: B256::ZERO,
            account: other_account,
            expected: Err(ConfigurableAccountStateError::InitialAccountMismatch {
                expected: account,
                actual: other_account,
            }),
        },
    ] {
        assert_eq!(
            signature(account, version).validate_account_commitment(stored),
            expected,
            "{case}"
        );
    }
}

#[cfg(feature = "serde")]
mod serde_json_and_binary {
    use super::{
        ConfigurableAccountSignature, MalformedEncoding, RlpError, TempoSignature, current_config,
        indexed_owner, malformed_configurable_account_encodings, owner_approval,
    };
    use alloy_primitives::{Address, Bytes};
    use serde::{
        Deserialize as _,
        de::{
            Error as _,
            value::{BorrowedBytesDeserializer, Error as DeError},
        },
    };
    use serde_json::{from_value, json, to_value};

    fn decode_binary_configurable_account_signature(
        bytes: &[u8],
    ) -> Result<ConfigurableAccountSignature, DeError> {
        ConfigurableAccountSignature::deserialize(BorrowedBytesDeserializer::new(bytes))
    }

    #[test]
    fn configurable_account_signature_serde_roundtrips_rlp_bytes() {
        let signature = ConfigurableAccountSignature::try_new(
            Address::repeat_byte(0x11),
            current_config(indexed_owner(2)),
            vec![owner_approval()],
        )
        .unwrap();
        let encoded = alloy_rlp::encode(&signature);

        let json = to_value(&signature).unwrap();
        assert_eq!(json, to_value(Bytes::from(encoded.clone())).unwrap());
        assert_eq!(
            from_value::<ConfigurableAccountSignature>(json).unwrap(),
            signature
        );
        assert_eq!(
            decode_binary_configurable_account_signature(&encoded),
            Ok(signature)
        );
        // The bytes hold exactly one signature.
        let trailing = [encoded, vec![0x80]].concat();
        assert_eq!(
            decode_binary_configurable_account_signature(&trailing),
            Err(DeError::custom(RlpError::UnexpectedLength))
        );
    }

    #[test]
    fn configurable_account_signature_serde_rejects_malformed_encodings() {
        for MalformedEncoding {
            case,
            encoded,
            error,
        } in malformed_configurable_account_encodings()
        {
            assert_eq!(
                decode_binary_configurable_account_signature(&encoded),
                Err(DeError::custom(error)),
                "{case}"
            );
            let json = to_value(Bytes::from(encoded)).unwrap();
            assert_eq!(
                from_value::<ConfigurableAccountSignature>(json)
                    .unwrap_err()
                    .to_string(),
                error.to_string(),
                "{case}"
            );
        }
    }

    #[test]
    fn tempo_signature_json_rejects_malformed_bytes_and_structured_form() {
        for MalformedEncoding { case, encoded, .. } in malformed_configurable_account_encodings() {
            let json = to_value(Bytes::from(encoded)).unwrap();
            assert!(from_value::<TempoSignature>(json).is_err(), "{case}");
        }

        let json = json!({
            "account": Address::repeat_byte(0x11),
            "signatures": [],
        });
        let error = from_value::<TempoSignature>(json).unwrap_err().to_string();
        assert!(
            error.contains("did not match any variant") || error.contains("missing field"),
            "unexpected error: {error}"
        );
    }
}

proptest! {
    #[test]
    fn proptest_configurable_account_signature_decode_follows_owner_approval_decoding(
        account in any::<Address>().prop_filter("configurable accounts are nonzero", |account| !account.is_zero()),
        approvals in prop::collection::vec(
            owner_approval_bytes(),
            1..=MAX_CONFIGURABLE_ACCOUNT_SIGNATURES,
        ),
    ) {
        let config = current_config(indexed_owner(2));
        let decoded = decode_exact::<ConfigurableAccountSignature>(
            encoded_configurable_account_signature(account, &config, approvals.clone()),
        );
        match approvals
            .iter()
            .map(|approval| decode_owner_approval(approval))
            .collect::<Result<Vec<_>, _>>()
        {
            // Accepted approvals decode in order and re-encode canonically.
            Ok(signatures) => {
                let decoded = decoded.unwrap();
                prop_assert_eq!(decoded.account(), account);
                prop_assert_eq!(decoded.config(), &config);
                prop_assert_eq!(decoded.signatures(), signatures.as_slice());

                let reencoded = alloy_rlp::encode(&decoded);
                let canonical_approvals = signatures
                    .iter()
                    .map(|signature| signature.to_bytes().to_vec())
                    .collect();
                prop_assert_eq!(
                    &reencoded,
                    &encoded_configurable_account_signature(account, &config, canonical_approvals)
                );
                prop_assert_eq!(
                    decode_exact::<ConfigurableAccountSignature>(reencoded),
                    Ok(decoded)
                );
            }
            // The first rejected approval's error is the signature's.
            Err(error) => prop_assert_eq!(decoded, Err(error)),
        }
    }
}

/// A version 0 single-owner witness over the account derived for it.
fn initial_signature() -> ConfigurableAccountSignature {
    let config = configurable_account_config(0, 1, &[(indexed_owner(2), 1)]);
    ConfigurableAccountSignature::try_new(
        config.derive_account().unwrap(),
        config,
        vec![PrimitiveSignature::default()],
    )
    .unwrap()
}

/// A version 0 single-owner delegate witness for `parent`, approved over the zero transaction hash.
fn signed_delegate(parent: Address) -> ConfigurableAccountSignature {
    let owner = PrivateKeySigner::from_bytes(&B256::repeat_byte(2)).unwrap();
    let config = configurable_account_config(0, 1, &[(owner.address(), 1)]);
    let account = config.derive_account().unwrap();
    let digest = configurable_account_digest(
        KeychainSignature::signing_hash(B256::ZERO, parent),
        account,
        0,
    );
    let approval = PrimitiveSignature::Secp256k1(owner.sign_hash_sync(&digest).unwrap());
    ConfigurableAccountSignature::try_new(account, config, vec![approval]).unwrap()
}

#[test]
fn tempo_signature_size_counts_each_allocation_once() {
    for count in [1, MAX_CONFIGURABLE_ACCOUNT_SIGNATURES] {
        for data_len in [0, 64] {
            let approval = if data_len == 0 {
                PrimitiveSignature::default()
            } else {
                PrimitiveSignature::WebAuthn(WebAuthnSignature {
                    webauthn_data: vec![0xff; data_len].into(),
                    r: B256::ZERO,
                    s: B256::ZERO,
                    pub_key_x: B256::ZERO,
                    pub_key_y: B256::ZERO,
                })
            };
            let mut config = configurable_account_config(0, 1, &[(indexed_owner(2), 1)]);
            config.owners.reserve(1);
            let mut approvals = vec![approval; count];
            approvals.reserve(1);
            let owners_capacity = config.owners.capacity();
            let approvals_capacity = approvals.capacity();
            let signature = ConfigurableAccountSignature::try_new(
                config.derive_account().unwrap(),
                config,
                approvals,
            )
            .unwrap();

            assert_eq!(
                TempoSignature::ConfigurableAccount(signature).size(),
                1 + size_of::<ConfigurableAccountSignature>()
                    + owners_capacity * size_of::<ConfigurableAccountOwner>()
                    + approvals_capacity * size_of::<PrimitiveSignature>()
                    + count * data_len,
            );
        }
    }
}

#[test]
fn bounded_access_key_envelope_roundtrips_and_rejects_v1() {
    let parent = indexed_owner(3);
    let configurable_account = signed_delegate(parent);
    let envelope =
        TempoSignature::Keychain(KeychainSignature::new(parent, configurable_account.clone()));
    let encoded = envelope.to_bytes();
    assert_eq!(TempoSignature::from_bytes(&encoded).unwrap(), envelope);
    assert_eq!(
        envelope.as_keychain().unwrap().key_id(&B256::ZERO).unwrap(),
        configurable_account.account()
    );
    assert!(matches!(
        envelope.as_keychain().unwrap().signature,
        AccountSignature::ConfigurableAccount(_)
    ));
    let mut legacy = encoded.to_vec();
    legacy[0] = SIGNATURE_TYPE_KEYCHAIN;
    assert!(TempoSignature::from_bytes(&legacy).is_err());
    // A keychain envelope cannot nest inside another.
    assert_eq!(
        TempoSignature::from_bytes(&[&encoded[..21], &encoded].concat()),
        Err("keychain signatures are not account signatures")
    );
    assert!(decode_exact::<AccountSignature>(alloy_rlp::encode(&encoded)).is_err());
    #[cfg(feature = "serde")]
    {
        use serde_json::{from_value, to_value};

        let json = to_value(&envelope).unwrap();
        assert_eq!(from_value::<TempoSignature>(json).unwrap(), envelope);
    }
}

#[test]
fn access_key_digest_binds_parent_before_configurable_account_domain() {
    let signature = initial_signature();
    let inner = B256::repeat_byte(0x42);
    let digest_a = signature.digest(KeychainSignature::signing_hash(inner, indexed_owner(3)));
    let digest_b = signature.digest(KeychainSignature::signing_hash(inner, indexed_owner(4)));
    assert_ne!(digest_a, digest_b);
}

#[test]
fn noncanonical_p256_owner_prehash_flag_canonicalizes() {
    // Preserve lenient P256 flag decoding inside a configurable account envelope while ensuring
    // its re-encoding uses the canonical flag and its owner approval remains valid.
    let signing_key = P256SigningKey::random(&mut OsRng);
    let encoded_point = signing_key.verifying_key().to_encoded_point(false);
    let pub_key_x = B256::from_slice(encoded_point.x().unwrap().as_ref());
    let pub_key_y = B256::from_slice(encoded_point.y().unwrap().as_ref());
    let owner = derive_p256_address(&pub_key_x, &pub_key_y);
    let config = configurable_account_config(0, 1, &[(owner, 1)]);
    let account = config.derive_account().unwrap();
    let digest = configurable_account_digest(B256::repeat_byte(0x42), account, 0);

    let prehashed = B256::from_slice(Sha256::digest(digest).as_ref());
    let signature: P256Signature = signing_key.sign_prehash(prehashed.as_slice()).unwrap();
    let (r, s) = signature.split_bytes();
    let canonical_signature = PrimitiveSignature::P256(P256SignatureWithPreHash {
        r: B256::from_slice(&r),
        s: normalize_p256_s(&s).expect("p256 crate produces valid s"),
        pub_key_x,
        pub_key_y,
        pre_hash: true,
    })
    .to_bytes();
    assert_eq!(
        canonical_signature[canonical_signature.len() - 1],
        1,
        "test setup should use canonical pre_hash=true encoding"
    );

    let mut noncanonical_signature = canonical_signature.to_vec();
    *noncanonical_signature.last_mut().unwrap() = 2;

    let envelope = |approval| {
        let mut encoded = vec![SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT];
        encoded.extend(encoded_configurable_account_signature(
            account,
            &config,
            vec![approval],
        ));
        encoded
    };
    let decoded = TempoSignature::from_bytes(&envelope(noncanonical_signature))
        .expect("noncanonical pre_hash flag decodes leniently");
    assert_eq!(
        decoded.to_bytes(),
        envelope(canonical_signature.to_vec()),
        "noncanonical owner approval re-encodes to the canonical configurable account envelope"
    );
    assert_eq!(
        decoded.as_configurable_account().unwrap().signatures()[0]
            .recover_signer(&digest)
            .unwrap(),
        owner
    );
}

#[cfg(feature = "serde")]
#[test]
fn configurable_account_signature_type_serializes_under_its_name() {
    use serde_json::{from_value, json, to_value};

    let key_type = AccountSignature::from(initial_signature()).signature_type();
    assert_eq!(key_type, SignatureType::ConfigurableAccount);
    assert_eq!(to_value(key_type).unwrap(), json!("configurableAccount"));
    assert_eq!(
        from_value::<SignatureType>(json!("configurableAccount")).unwrap(),
        SignatureType::ConfigurableAccount
    );
    assert!(from_value::<SignatureType>(json!("multisig")).is_err());
}

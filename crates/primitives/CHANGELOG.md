# Changelog

## `tempo-primitives@2.0.0`

### Minor Changes

- Renamed `AASigned::populate_key_id` to `populate_secp256k1_key_id`: it and serialization recover only secp256k1 access keys. Every other keychain signature serializes the `keyId` it names without a verification. (by Matthias Seitz, [#10072](https://github.com/tempoxyz/tempo/pull/10072))

### Patch Changes

- Enabled the `ml-dsa` `alloc` feature so the no_std ML-DSA-65 verifier keeps its key state on the heap, cutting its stack use from about 190 KiB to about 80 KiB. (by Tanishk Goyal, [#10084](https://github.com/tempoxyz/tempo/pull/10084))

## `tempo-primitives@1.18.0`

### Minor Changes

- Changed TIP-1190 SLH-DSA-SHAKE-128s (`0x06`) and TIP-1193 ML-DSA-65 (`0x0a`) address derivation to `address = last20(keccak256(T || DOMAIN_TAG[T] || public_key))`, where `T` is the one-byte signature type and `DOMAIN_TAG[T] = keccak256(ADDRESS_DOMAIN[T])` is a fixed-length 32-byte tag, instead of SHAKE256 over the raw domain string. The domain strings are now chain-neutral: `slh-dsa-shake-128s:address:v1` and `ml-dsa-65:address:v1`. Added `SLH_DSA_128S_ADDRESS_DOMAIN_TAG` and `ML_DSA_65_ADDRESS_DOMAIN_TAG`. Addresses of both types change; anything that derived `0x06` or `0x0a` addresses with 1.17.0 must update. (by dankrad, [#9955](https://github.com/tempoxyz/tempo/pull/9955))
- Added SLH-DSA-SHAKE-128s and ML-DSA-65 to the `mock-crypto` provider ([#9978](https://github.com/tempoxyz/tempo/pull/9978)): `crypto::mock::slh_dsa_128s` and `crypto::mock::ml_dsa_65` build mock signatures bound to the public key and digest, and with mocks installed `verify_slh_dsa_128s` and `verify_ml_dsa_65` also accept them. `crypto::mock::VERSION` is now 2; version 1 mock signatures are unchanged. (by @0xrusowsky, [#10054](https://github.com/tempoxyz/tempo/pull/10054))

### Patch Changes

- Raised the minimum `alloy-primitives`, `alloy-sol-types` and `alloy-json-abi` to 1.8.1 ([#9972](https://github.com/tempoxyz/tempo/pull/9972)). (by @0xrusowsky, [#10054](https://github.com/tempoxyz/tempo/pull/10054))

## `tempo-primitives@1.17.0`

### Minor Changes

- Added `AASigned::configurable_account_signatures`, which returns the configurable account signatures approving a transaction: the outer signature, directly or inside a keychain envelope, then the inline key authorization's. (by Tanishk Goyal, [#9132](https://github.com/tempoxyz/tempo/pull/9132))
- Added `AASigned::populate_key_id`, which recovers and caches a keychain signature's access key ID so clones and serialization reuse it. (by Matthias Seitz, [#9596](https://github.com/tempoxyz/tempo/pull/9596))
- Added `tempo_primitives::account::{encode_config_commitment, decode_config_commitment}`, the TIP-1108 account configuration commitment codec. (by @joshieDo, [#8474](https://github.com/tempoxyz/tempo/pull/8474))
- Added `Call::new(to, input)`, which builds a zero-value `Call`. (by @0xrusowsky, [#9313](https://github.com/tempoxyz/tempo/pull/9313))
- Derived configurable account addresses as the last 20 bytes of the keccak of the initial configuration (TIP-1110), and added `ConfigurableAccountConfig::derivation_gas` for the gas of that hash. (by @joshieDo, [#8741](https://github.com/tempoxyz/tempo/pull/8741))
- From T14 a configurable account can act as an access key. A V2 `KeychainSignature` now carries an `AccountSignature`: a primitive approval or the delegate's owner quorum. `SignatureType::ConfigurableAccount` (3) names such a delegate in a key authorization, which is rejected before T14. The handler checks the delegate's account, code and configuration commitment, registers it on first use and charges its account access; a primitive key whose ID has since migrated accepts its owner quorum. Gas estimation rejects a configurable key type without a configuration witness, the signature verifier rejects configurable keychain signatures, and zones reject configurable delegates. (by @joshieDo, [#8750](https://github.com/tempoxyz/tempo/pull/8750))
- From T14 a configurable account can sign key authorizations. `SignedKeyAuthorization.signature` is now an `AccountSignature`: a primitive root signature or the account's owner quorum, with the same wire encoding. `SignedKeyAuthorization::authorizing_account` returns the named configurable account, and `recover_signer` fails for one. Sender recovery verifies the grant's owner quorum, and the handler checks the grant account's code and configuration commitment and registers it on first use. The Tempo Accounts store persists configurable-signed key authorizations, and zones reject them. (by @joshieDo, [#8755](https://github.com/tempoxyz/tempo/pull/8755))
- Signer recovery now verifies configurable account owner quorums: `TempoSignature::recover_signer` returns a recovery error for invalid approvals. `ConfigurableAccountSignature` caches the last verified digest, so `verify_approvals` of an already recovered signature is free, and gains `recover_account`. (by @joshieDo, [#8750](https://github.com/tempoxyz/tempo/pull/8750))
- From T14 a configurable account can send its own transactions: `TempoSignature::ConfigurableAccount` (type byte `0x05`) carries the owner quorum, the handler checks the account, its code and its configuration commitment, registers the account on first use and verifies the quorum, and a configurable sender can rotate its owners with `updateConfig`. `TempoSignature::signature_type` is now `primitive_signature_type` and returns `None` for a configurable account signature, and `TempoInvalidTransaction::ConfigurableAccount` reports the new `ConfigurableAccountError`. Zones reject configurable account signatures and calls that configure an account. (by @joshieDo, [#8750](https://github.com/tempoxyz/tempo/pull/8750))
- Added `ConfigurableAccountSignature::verify_approvals` and `ConfigurableAccountSignature::validate_account_commitment`, which check owner approvals and the account commitment without reading state, along with `ConfigurableAccountStateError`, `ConfigurableAccountQuorumError::OwnerSignatureRecoveryFailed` and `CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN`. Transaction signatures do not accept configurable account signatures yet. (by @joshieDo, [#8502](https://github.com/tempoxyz/tempo/pull/8502))
- Added configurable account primitives: `ConfigurableAccountOwner`, `ConfigurableAccountConfig` and `ConfigurableAccountSignature`, with their encoding, account derivation, configuration commitments and owner-quorum weight accounting. Transaction signatures do not accept them yet. (by @joshieDo, [#8502](https://github.com/tempoxyz/tempo/pull/8502))
- Moved EVM execution from revm and alloy-evm to evm2 and removed the `tempo-revm` crate. `tempo-hardfork`, `tempo-primitives` and `tempo-chainspec` expose evm2 types behind their `evm` features in place of their revm and alloy-evm equivalents. `tempo-alloy` drops its `revm` feature and `TempoTransactionRequest::try_into_tempo_tx_env`; its `reth` feature now converts requests into evm2 transaction environments. (by Arsenii Kulikov, [#7871](https://github.com/tempoxyz/tempo/pull/7871))
- Added TIP-1193 ML-DSA-65 signatures from T15: signature type `0x0a` (`PrimitiveSignature::MlDsa65`, `0x0a || public_key || signature`, 5,262 bytes) and keychain `SignatureType::MlDsa65` (5). ML-DSA-65 is accepted wherever SLH-DSA is (standalone sender, configurable account owner approval, Keychain V2 access key, key authorization root, `ISignatureVerifier`, payment-channel vouchers), and like SLH-DSA never in a V1 keychain signature. From T15 both SLH-DSA and ML-DSA keys also sign 7702 authorizations (`tempo_authorization_list`), whose SLH-DSA entries count toward the builder's per-block SLH-DSA cap. The owner is `last20(SHAKE256("tempo:ml-dsa-65:address:v1" || public_key, 256))`; signatures are pure-mode FIPS 204 with an empty context over the same 32-byte digest a classical signature signs in that role. Verification costs 40,000 gas plus the calldata of the whole encoding. `SignatureType::is_active_at` now decides whether a signature type is valid at a hardfork; `ConfigurableAccountError::SlhDsaInactive` is renamed `InactiveSignatureType`; `ConfigurableAccountSignatureError::OwnerSignatureTooLarge` and `InvalidSlhDsaSignatureLength` are removed, as primitive signature decoding already bounds every owner approval. `configurableAccountSimulation` approvals accept `keyType: "mlDsa65"`. (by Arsenii Kulikov, [#9866](https://github.com/tempoxyz/tempo/pull/9866))
- Added `tempo_primitives::crypto` with `verify_p256`, `verify_webauthn`, `verify_ed25519` and, with `std`, `verify_p384_der` and `verify_p384_fixed`, plus `KeychainVersion::signing_hash` and `P256SignatureWithPreHash::digest`. With `mock-crypto`, `crypto::mock` adds keyed mock signature builders, and `mock::install` makes every check also accept them. (by @0xrusowsky, [#9506](https://github.com/tempoxyz/tempo/pull/9506))
- Added `tt_signature::p256_keypair` behind the `test-utils` feature: a random P256 signing key with its public key coordinates and derived address. (by @0xrusowsky, [#9327](https://github.com/tempoxyz/tempo/pull/9327))
- Added `tempo_primitives::test_utils` behind the `test-utils` feature: `actors`, `actors_vec` and `amounts`, drawn from a per-thread test RNG seeded from `TEMPO_TEST_SEED` (or randomly, printing the seed on panic so failures replay). (by @0xrusowsky, [#9312](https://github.com/tempoxyz/tempo/pull/9312))
- Added `signers` and `signers_vec` to `tempo_primitives::test_utils`: private-key signers drawn from the same seeded test RNG as `actors` and `amounts`. (by @0xrusowsky, [#9326](https://github.com/tempoxyz/tempo/pull/9326))
- Added `TempoSignature::intrinsic_verification_gas()` and exposed the gas costs for expiring nonces and keychain validation as `EXPIRING_NONCE_GAS` and `KEYCHAIN_VALIDATION_GAS`. (by @0xrusowsky, [#9945](https://github.com/tempoxyz/tempo/pull/9945))
- Added TIP-1190 SLH-DSA-SHAKE-128s access keys from T15. A key of type `SlhDsa128` (keychain `SignatureType` 4) is granted inline or with `authorizeKey`, and signs the same digest a classical key signs: Keychain V2 transactions over `keccak256(0x04 || S || user_address)` and `verifyKeychain` messages over `keccak256(0x04 || hash || account)`; its key id is the SLH-DSA address. A V1 keychain signature still rejects SLH-DSA. Configurable delegates' SLH-DSA owner approvals sign the configurable account digest of the same keychain hash, and key authorizations accept a standalone SLH-DSA root signature, or SLH-DSA owner approvals of a configurable grant, over the authorization's signature hash. Before T15 every SLH-DSA access-key form is rejected with `InactiveSignatureType`. Gas estimation models an SLH-DSA access key under a Keychain V2 signature. (by Tanishk Goyal, [#9781](https://github.com/tempoxyz/tempo/pull/9781))
- Added TIP-1190 SLH-DSA-SHAKE-128s owner approvals for configurable accounts from T15: signature type `0x06` (`PrimitiveSignature::SlhDsa128s`, `0x06 || public_key || signature`, 7,889 bytes), accepted as a configurable account owner approval and as a standalone transaction signature. Other entries in this release also accept it as a Keychain V2 access key ([#9781](https://github.com/tempoxyz/tempo/pull/9781)) and in 7702 authorizations and payment-channel vouchers ([#9866](https://github.com/tempoxyz/tempo/pull/9866)); a V1 keychain signature never accepts it. The owner is `last20(SHAKE256("tempo:slh-dsa:shake-128s:address:v1" || public_key, 256))`. SLH-DSA signatures are pure-mode FIPS 205 with an empty context over the same 32-byte digest a classical signature signs in that role: the TIP-1107 owner-approval digest for configurable account approvals, the transaction signing hash for a standalone sender, and `hash` for `ISignatureVerifier.recover`/`verify`. Verification costs 128,000 gas plus the calldata of the whole encoding. `configurableAccountSimulation` approvals accept `keyType: "slhDsa128"` (alias `"slhDsa"`) for gas estimation. A top-level `keyType` of SLH-DSA estimates a standalone SLH-DSA sender. (by Tanishk Goyal, [#9781](https://github.com/tempoxyz/tempo/pull/9781))
- Added `TempoEvmKind`, the kind of Tempo EVM (L1 or zone), which fixes the protocol rules that differ between Tempo and its zones. `TempoEvmExt::new(kind, fee_manager)` replaces `TempoEvmExt::with_fee_manager`, and `PrecompileStorageProvider::kind` replaces `set_revert_blocked_inbound` and `revert_blocked_inbound`. Blocked TIP-1028 inbounds now revert in every storage context over a zone EVM, not only inside zone precompile calls from T15; before T15 no zone path could reach a blocked inbound, so historical execution is unchanged. `TIP20Token::mint_with_role` is removed: TIP-20 mints on zones authorize recipients with TIP-403 `Recipient` from T13 on their own. (by @0xrusowsky, [#8987](https://github.com/tempoxyz/tempo/pull/8987))
- Added TIP-1094 zone deposit addresses to the T15 `ZonePortal` runtime and bindings: `depositVirtual`, `retireAddressVersionsBelow` and `minimumAddressVersion`, the `VirtualDepositMade` and `AddressVersionsRetired` events, and the `InvalidVirtualDeposit`, `AddressVersionRetired` and `InvalidVersionRetirement` errors. Added the zone address registry (`IZoneAddressRegistry`, `MasterRegistered`), the inbox `initializeVirtualAddressKey` call with the `VirtualDepositProcessed`, `VirtualDepositFailed` and `VirtualAddressKeyInitialized` events, and the outbox `InvalidWithdrawalRecipient` error. `TempoAddressExt::is_valid_master` now takes the hardfork and rejects zone deposit addresses from T15. (by @Rjected, [#8864](https://github.com/tempoxyz/tempo/pull/8864))

### Patch Changes

- `AASigned` deserialization now ignores the supplied `hash` and computes it from the transaction. (by @emmajam, [#9939](https://github.com/tempoxyz/tempo/pull/9939))
- Built signed transactions with `SignableTransaction::into_signed` instead of `Signed::new_unhashed` (same lazy hashing). (by @joshieDo, [#8839](https://github.com/tempoxyz/tempo/pull/8839))
- Used `alloy_rlp::encode` and the RLP header length helper instead of hand-rolled encoding, without changing encodings. (by @joshieDo, [#8841](https://github.com/tempoxyz/tempo/pull/8841))
- Used alloy's U256, B256 and Bytes conversion helpers instead of hand-written conversions. (by @joshieDo, [#8844](https://github.com/tempoxyz/tempo/pull/8844))
- `TempoTxEnvelope::size` counts the full inline enum for every transaction type, so legacy, EIP-2930, EIP-1559 and EIP-7702 transactions are no longer reported at about a quarter of their in-memory size. (by Matthias Seitz, [#9330](https://github.com/tempoxyz/tempo/pull/9330))
- The DKG boundary outcome check is skipped for blocks without a proposer public key, which are blocks executed outside consensus, such as RPC simulations and pending-block environments. Documented when `TempoBlockExt::proposer_public_key` is `None`. (by Richard Janis Goldschmidt, [#9417](https://github.com/tempoxyz/tempo/pull/9417))
- Moved function-local `use`s to module scope. No public API or behavior changes. (by @joshieDo, [#8920](https://github.com/tempoxyz/tempo/pull/8920))

## `tempo-primitives@1.16.0`

_Tagged but not published to crates.io; these changes first shipped in `1.17.0`._

## `tempo-primitives@1.11.0`

### Minor Changes

- Added the T10 hardfork and moved TIP-1091 activation (ZoneFactory precompile and shared Zone runtime installation) from T9 to T10, so the ZonePortal runtime can still change after the audit without reopening T9. (by @HamdiAllam, [#7244](https://github.com/tempoxyz/tempo/pull/7244))
- Implemented TIP-1093 by extending the expiring nonce validity window to five minutes and the replay-protection ring to 3,000,000 entries at T11 activation. (by @HamdiAllam, [#7244](https://github.com/tempoxyz/tempo/pull/7244))

## `tempo-primitives@1.10.1`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

## `tempo-primitives@1.10.0`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

### Minor Changes

- Bump the Tempo SDK crate set to the `1.10` minor release. (by @DerekCofausper, [#6610](https://github.com/tempoxyz/tempo/pull/6610))

## `tempo-primitives@1.9.1`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

### Patch Changes

- Moved `SYSTEM_PRECOMPILES` from `tempo-precompiles` to `tempo-contracts` and replaced the `is_precompile_address` function with an `is_precompile` method on the `TempoAddressExt` trait in `tempo-primitives`. (by @DerekCofausper, [#6535](https://github.com/tempoxyz/tempo/pull/6535))

## `tempo-primitives@1.9.0`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

### Minor Changes

- Extracts Tempo hardfork definitions and activation schedules into a new `tempo-hardfork` crate for SDK reuse without chainspec dependencies.
- Updates `tempo-alloy` to depend on and re-export `tempo-hardfork` instead of `tempo-chainspec`. (by @DerekCofausper, [#6480](https://github.com/tempoxyz/tempo/pull/6480))

## `tempo-primitives@1.8.1`

## `tempo-primitives@1.8.0`

### Minor Changes

- Added T6 admin access key support for account keychain authorization and SDK transaction builders. (by @DerekCofausper, [#4650](https://github.com/tempoxyz/tempo/pull/4650))

### Patch Changes

- Reject channel reserve payment-lane calls with malformed Tempo signature encodings. (by @DerekCofausper, [#4650](https://github.com/tempoxyz/tempo/pull/4650))

## `tempo-primitives@1.7.3`

## `tempo-primitives@1.7.2`

### Patch Changes

- Bumped alloy to `2.0.5` and updated transitive dependencies.
- Dropped constructor helpers in favor of the newly auto-generated ones by the `sol!` macro. (by @ArseniiKulikov, [#4058](https://github.com/tempoxyz/tempo/pull/4058))

## `tempo-primitives@1.7.0`

### Minor Changes

- Enshrined the stricter TIP-1045 payment classifier (`is_payment_v2`) at the T5 hardfork for consensus-level payment lane validation. Relaxed the v2 classifier to allow bounded `key_authorization` (RLP length ≤ 1024 bytes). (by @DerekCofausper, [#4019](https://github.com/tempoxyz/tempo/pull/4019))
- Moved TIP-20 and TIP-1022 virtual-address helpers (`is_tip20_prefix`, `is_virtual_address`, `decode_virtual_address`, `make_virtual_address`, `MasterId`, `UserTag`) from `tempo-precompiles` into a new `TempoAddressExt` trait on `Address` in `tempo-primitives`. Updated all consumers to use the new trait methods (`address.is_tip20()`, `address.is_virtual()`, `Address::new_virtual(...)`, etc.). (by @DerekCofausper, [#4019](https://github.com/tempoxyz/tempo/pull/4019))

## `tempo-primitives@1.6.0`

### Minor Changes

- Store `TempoTransaction.valid_before` and `valid_after` as `Option<NonZeroU64>` so omitted validity bounds remain distinct from zero in RLP and serde handling. Reject zero-valued validity bounds when building AA transactions from `TempoTransactionRequest`. (by @legion2002, [#3501](https://github.com/tempoxyz/tempo/pull/3501))

### Patch Changes

- Bump alloy to 2.0.0, reth to rev `bfb7ab7`, and related dependencies (`reth-codecs` 0.2.0, `reth-primitives-traits` 0.2.0, `alloy-evm` 0.31.0, `revm-inspectors` 0.37.0). Adapt code for upstream API changes including the `TransactionBuilder`/`NetworkTransactionBuilder` trait split, new `BlockHeader` methods (`block_access_list_hash`, `slot_number`), the `slot_number` field on payload builder attributes, the `ExecutionWitnessMode` parameter on `witness`, and `PartialEq` on `TempoBlockEnv`. (by @0xrusowsky, @figtracer, @stevencartavia [#3569](https://github.com/tempoxyz/tempo/pull/3569))

## `tempo-primitives@1.5.1`

### Patch Changes

- Add call-scope support to keychain SDK: `authorize_key`, `revoke_key`, `set_allowed_calls`, `CallScopeBuilder`, and `KeyRestrictions` builders. Extend `TempoTransactionRequest` with key-type, key-data, and key-authorization builder methods. (by @0xrusowsky, [#3495](https://github.com/tempoxyz/tempo/pull/3495))
- Implement TIP-1011 enhanced access key permissions with exact permission matching for keychain operations. (by @0xrusowsky, [#3495](https://github.com/tempoxyz/tempo/pull/3495))

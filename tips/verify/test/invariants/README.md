# Tempo Invariants

## Stablecoin DEX

Migrated to Rust invariants in `crates/invariants` (`TEMPO-DEX-*`).
See `crates/invariants/INVARIANTS.md` for the full catalog.

## FeeAMM and FeeManager

Migrated to Rust invariants in `crates/invariants` (`TEMPO-AMM-*`, `TEMPO-FEE-*`).
See `crates/invariants/INVARIANTS.md` for the full catalog.

## TIP-1000, TIP-1010, TIP-1060, and Tempo Transactions

Migrated to Rust invariants in `crates/invariants` (`TEMPO-BLOCK-*`, `TEMPO-TX-*`, `TEMPO-SC-*`).
See `crates/invariants/INVARIANTS.md` for the full catalog.

## Nonce

The Nonce precompile manages 2D nonces for accounts, enabling multiple independent nonce sequences per account identified by a nonce key.

### Nonce Increment Invariants

- **TEMPO-NON1**: Monotonic increment - nonces only ever increase by exactly 1 per increment operation.
- **TEMPO-NON2**: Ghost state consistency - actual nonce values always match tracked ghost state.
- **TEMPO-NON3**: Read consistency - `getNonce` returns the correct value after any number of increments.

### Protocol Nonce Invariants

- **TEMPO-NON4**: Protocol nonce rejection - nonce key 0 is reserved for protocol nonces and reverts with `ProtocolNonceNotSupported` when accessed through the precompile.

### Independence Invariants

- **TEMPO-NON5**: Account independence - incrementing one account's nonce does not affect any other account's nonces.
- **TEMPO-NON6**: Key independence - incrementing one nonce key does not affect any other nonce key for the same account.

### Edge Case Invariants

- **TEMPO-NON7**: Large nonce key support - `type(uint256).max - 1` works correctly as a nonce key. Note: `type(uint256).max` is reserved for `TEMPO_EXPIRING_NONCE_KEY`.
- **TEMPO-NON8**: Strict monotonicity - multiple sequential increments produce strictly increasing values with no gaps.

### Overflow Invariants

- **TEMPO-NON9**: Nonce overflow protection - incrementing a nonce at `u64::MAX` reverts with `NonceOverflow`. Rust uses `checked_add(1)` which returns an error on overflow.
- **TEMPO-NON10**: Invalid key increment rejection - `increment_nonce(key=0)` reverts with `InvalidNonceKey` (distinct from `ProtocolNonceNotSupported` used for reads).

### Reserved Key Invariants

- **TEMPO-NON11**: Reserved expiring nonce key - `type(uint256).max` is reserved for `TEMPO_EXPIRING_NONCE_KEY`. Reading it returns 0 for uninitialized accounts (readable but reserved for special use).

## TIP-403 Registry and TIP-1015 Compound Policies

Migrated to Rust invariants in `crates/invariants` (`TEMPO-TIP403-*`).
See `crates/invariants/INVARIANTS.md` for the full catalog.


## AccountKeychain

The AccountKeychain precompile manages authorized Access Keys for accounts, enabling Root Keys to provision scoped secondary keys with expiry timestamps and per-TIP20 token spending limits.

### Global Invariants

These are checked after every fuzz run:

- **TEMPO-KEY13**: Key data consistency - all key data (expiry, enforceLimits, signatureType) matches ghost state for tracked keys.
- **TEMPO-KEY14**: Spending limit consistency - all spending limits match ghost state for active keys with limits enforced.
- **TEMPO-KEY15**: Revocation permanence - revoked keys remain revoked (isRevoked stays true).
- **TEMPO-KEY16**: Signature type consistency - key signature type matches ghost state for all active keys.

### Per-Handler Assertions

These verify correct behavior when the specific function is called:

#### Key Authorization

- **TEMPO-KEY1**: Key authorization - `authorizeKey` correctly stores key info (keyId, expiry, signatureType, enforceLimits).
- **TEMPO-KEY2**: Spending limit initialization - initial spending limits are correctly stored when `enforceLimits` is true.

#### Key Revocation

- **TEMPO-KEY3**: Key revocation - `revokeKey` marks key as revoked and clears expiry.
- **TEMPO-KEY4**: Revocation finality - revoked keys cannot be reauthorized (reverts with `KeyAlreadyRevoked`).

#### Spending Limits

- **TEMPO-KEY5**: Limit update - `updateSpendingLimit` correctly updates the spending limit for a token.
- **TEMPO-KEY6**: Limit enforcement activation - calling `updateSpendingLimit` on a key with `enforceLimits=false` enables limit enforcement.

#### Input Validation

- **TEMPO-KEY7**: Zero key rejection - authorizing a key with `keyId=address(0)` reverts with `ZeroPublicKey`.
- **TEMPO-KEY8**: Duplicate key rejection - authorizing a key that already exists reverts with `KeyAlreadyExists`.
- **TEMPO-KEY9**: Non-existent key revocation - revoking a key that doesn't exist reverts with `KeyNotFound`.

#### Isolation

- **TEMPO-KEY10**: Account isolation - keys are scoped per account; the same keyId can be authorized for different accounts with different settings.
- **TEMPO-KEY11**: Transaction key context - `getTransactionKey` returns `address(0)` when called outside of a transaction signed by an access key.
- **TEMPO-KEY12**: Non-existent key defaults - `getKey` for a non-existent key returns default values (keyId=0, expiry=0, enforceLimits=false).

#### Expiry Boundaries

- **TEMPO-KEY17**: Expiry at current timestamp is expired - Rust uses `timestamp >= expiry` so `expiry == block.timestamp` counts as expired.
- **TEMPO-KEY18**: Operations on expired keys fail with `KeyExpired` - `updateSpendingLimit` on a key where `timestamp >= expiry` reverts.

#### Signature Type Validation

- **TEMPO-KEY19**: Invalid signature type rejection - enum values >= 4 (>= 3 before T14, where `ConfigurableAccount = 3` is not yet accepted) are invalid and revert with `InvalidSignatureType`.

#### Transaction Context

> **Note**: KEY20/21 cannot be tested in Foundry invariant tests because `transaction_key` uses transient storage (TSTORE/TLOAD) which `vm.store` cannot modify. These invariants require integration tests in `crates/node/tests/it/` that submit real signed transactions.

- **TEMPO-KEY20**: Main-key-only administration - `authorizeKey`, `revokeKey`, and `updateSpendingLimit` require `transaction_key == 0` (Root Key context). When called with a non-zero transaction key (i.e., from an Access Key), these operations revert with `UnauthorizedCaller`. This ensures only the Root Key can manage Access Keys.
- **TEMPO-KEY21**: Spending limit tx_origin enforcement - spending limits are only consumed when `msg_sender == tx_origin`. Contract-initiated transfers (where msg_sender is a contract, not the signing EOA) do not consume the EOA's spending limit. This prevents contracts from unexpectedly draining a user's spending limits.


## TIP-1022 Virtual Addresses

### Registry & Address Invariants

- **TEMPO-VA1**: Registration determinism - each fixed `(master, salt)` fixture registers exactly the `masterId` implied by `bytes4(keccak256(abi.encodePacked(master, salt))[4:8])`.
- **TEMPO-VA2**: Master ID uniqueness - no two registered fixtures share a `masterId`.
- **TEMPO-VA3**: Decode round-trip - `decodeVirtualAddress(makeVirtualAddress(masterId, userTag))` returns the original `masterId` and `userTag`.
- **TEMPO-VA4**: Registered resolution - `resolveRecipient(virtual)` and `resolveVirtualAddress(virtual)` both return the registered master for every tracked alias.
- **TEMPO-VA5**: Non-virtual passthrough - `resolveRecipient(nonVirtual)` returns the literal address unchanged.

### TIP-20 Forwarding Invariants

- **TEMPO-VA6**: Unregistered resolution is atomic - calls to unregistered virtual aliases revert with no balance, allowance, supply, or event changes.
- **TEMPO-VA7**: Transfer forwarding exactness - `transfer` and `transferWithMemo` debit the sender exactly once and credit the resolved master exactly once.
- **TEMPO-VA8**: Allowance forwarding exactness - `transferFrom` and `transferFromWithMemo` apply forwarding without changing allowance semantics.
- **TEMPO-VA9**: Mint forwarding exactness - `mint` and `mintWithMemo` credit only the resolved master and increase total supply by exactly `amount`.
- **TEMPO-VA10**: Zero-balance invariant - `balanceOf(virtual) == 0` for every tracked alias after every run.
- **TEMPO-VA11**: Two-hop transfer events - plain transfer paths emit `Transfer(sender, virtual, amount)` followed by `Transfer(virtual, master, amount)`.
- **TEMPO-VA12**: Memo and mint event attribution - memo events and `Mint` events use the virtual alias as the recipient-facing address, with the forwarding hop emitted last.
- **TEMPO-VA13**: Self-forward neutrality - master-to-own-alias transfers have zero net balance effect on the master while still emitting both hops.

### Policy & Reward Invariants

- **TEMPO-VA14**: Policy-on-master semantics - recipient and mint-recipient authorization is evaluated on the resolved master, not the alias.
- **TEMPO-VA15**: Policy-operation rejection - TIP-403 configuration APIs reject virtual aliases as literal policy members.
- **TEMPO-VA16**: Reward-recipient rejection - `setRewardRecipient` rejects virtual aliases.

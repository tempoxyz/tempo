# Tempo invariants

Generated from each check's metadata by `the_catalog_lists_every_check`.

| ID | Severity | Since | Until | Spec | Covers | Invariant |
|---|---|---|---|---|---|---|
| `TEMPO-TIP20-SUPPLY-BALANCES` |  |  |  |  |  | A token's total supply moves by exactly the sum of its balances' moves. |
| `TEMPO-TIP20-TRANSFER-EVENTS` |  |  |  |  |  | Each balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns, never leaving `U256` between them. |
| `TEMPO-TIP20-SUPPLY-CAP` |  |  |  |  |  | A token's total supply never exceeds its supply cap. |
| `TEMPO-TIP20-ROLE-AUTHZ` |  |  |  |  |  | Only an account holding a token's role calls the token directly for what the role gates: mint, pause, unpause, burnBlocked and burnAt. |
| `TEMPO-FEE-CUSTODY` |  |  |  |  | TEMPO-FEE5 | The fee manager holds, of each token, at least its pools' reserves of it plus the fees it collected in it. |
| `TEMPO-AMM-POOL-SHAPE` |  |  |  |  | TEMPO-AMM30 | A pool is uninitialized (no LP supply, reserves or LP) or has at least the locked minimum LP supply. |
| `TEMPO-AMM-LP-SUPPLY` |  |  |  |  |  | An initialized pool's LP holders hold at most its LP supply less the locked minimum. |
| `TEMPO-FEE-CUSTODY-STEP` |  |  |  |  |  | The fee manager's holdings of each token never fall by more than what it owes in it. |
| `TEMPO-AMM-MINT-SUPPLY` |  |  |  |  | TEMPO-AMM2 | The LP supply grows by exactly the minted liquidity, plus `MIN_LIQUIDITY` on a pool's first mint. |
| `TEMPO-AMM-MINT-BALANCE` |  |  |  |  | TEMPO-AMM3 | Each LP balance of a pool grows by exactly the liquidity minted to it. |
| `TEMPO-AMM-MINT-RESERVE` |  |  |  |  | TEMPO-AMM4 | The validator reserve grows by exactly the validator tokens deposited. |
| `TEMPO-AMM-BURN-PRO-RATA` |  |  |  |  |  | A burn pays `liquidity * reserve / totalSupply` of each token, rounded down. |
| `TEMPO-AMM-EXIT` |  |  |  |  |  | An LP holder burning its whole position never halts or panics. |
| `TEMPO-DEX-CUSTODY` |  |  |  |  |  | The DEX holds, of each token, at least its users' internal balances of it plus its live orders' escrow in it. |
| `TEMPO-DEX-CUSTODY-STEP` |  |  |  |  |  | The DEX's holdings of each token never fall by more than what it owes in it. |
| `TEMPO-ACCOUNT-COMMITMENT-KEPT` |  |  |  | TIP-1107 |  | A commitment is never cleared. |
| `TEMPO-ACCOUNT-COMMITMENT-BY-SELF` |  |  |  | TIP-1107 |  | Only registration, the account's own owner update or its migration changes its commitment. |
| `TEMPO-ACCOUNT-COMMITMENT-EVENT` |  |  |  | TIP-1107 |  | A changed commitment is announced, registration included. |
| `TEMPO-ACCOUNT-COMMITMENT-HASH` |  |  |  | TIP-1107 |  | The commitment is the hash of the configuration that wrote it. |
| `TEMPO-ACCOUNT-CONFIG-RULES` |  |  |  | TIP-1107 |  | Every carried or announced configuration passes the configuration rules. |
| `TEMPO-ACCOUNT-SIGNER-REGISTERED` |  |  |  | TIP-1107 |  | Every configurable signer has a commitment afterwards. |
| `TEMPO-ACCOUNT-QUORUM-COMMITMENT` |  |  |  | TIP-1107 |  | A quorum matches its account's commitment, or derives its address. |
| `TEMPO-ACCOUNT-SENDER-QUORUM` |  |  |  | TIP-1107 |  | The transaction's own configurable signature names its sender. |
| `TEMPO-ACCOUNT-QUORUM-WEIGHT` |  |  |  | TIP-1107 |  | Approvals are ascending owners that reach the threshold and fall below it without any one. |
| `TEMPO-ACCOUNT-APPROVAL-BOUNDS` |  |  |  | TIP-1107 |  | 1 to 8 approvals, each at most 2,049 bytes. |
| `TEMPO-ACCOUNT-UPDATE-QUORUM` |  |  |  | TIP-1107 |  | Owner updates are signed directly by the account's quorum. |
| `TEMPO-ACCOUNT-UPDATE-VERSION` |  |  |  | TIP-1107 |  | Each owner update keeps the salt and bumps the version by one. |
| `TEMPO-ACCOUNT-UPGRADE-ROOT` |  |  |  | TIP-1113 |  | Migration is signed by the sender's own original key, without an authorization list. |
| `TEMPO-ACCOUNT-UPGRADE-FRESH` |  |  |  | TIP-1113 |  | Only an account without a commitment migrates. |
| `TEMPO-ACCOUNT-UPGRADE-CONFIG` |  |  |  | TIP-1113 |  | Migration stores the version-1 configuration's hash under the upgrade salt. |
| `TEMPO-ACCOUNT-ROOT-KEY-RETIRED` |  | T14 |  | TIP-1113 |  | An ordinary signature is never authority for an account with a commitment. |
| `TEMPO-ACCOUNT-FORK-GATED` |  |  | T14 | TIP-1111 |  | Before T14, no configurable signatures or key-type-3 grants. |
| `TEMPO-ACCOUNT-FAILED-ROLLBACK` |  |  |  | TIP-1107 |  | A failed transaction keeps no owner update or migration, only registration. |
| `TEMPO-ACCOUNT-DERIVED-ADDRESS` |  |  |  | TIP-1107 |  | A registering account's address is outside the reserved address spaces. |
| `TEMPO-ACCOUNT-GRANT-SIGNER` |  | T14 |  | TIP-1111 |  | An inline grant is signed by its parent's own key or quorum, or by an admin key the parent already had that also signs the transaction. |
| `TEMPO-ACCOUNT-GRANT-TYPE` |  | T14 |  | TIP-1111 |  | An access key using a grant made in the same transaction signs as the grant's key type. |
| `TEMPO-ACCOUNT-ACCESS-KEY-TYPE` |  | T14 |  | TIP-1111 |  | An access key signs as the key type its grant stores, except that a configurable signature may use an ordinary grant whose key ID already has a commitment. |
| `TEMPO-ACCOUNT-GRANT-AUTHORITY` |  | T14 |  | TIP-1111 |  | Grants change only in the parent's own transactions, by its key or quorum, and never as an admin key. |
| `TEMPO-ACCOUNT-MARKER` |  |  |  | TIP-1107 |  | An account with a commitment has the 0xef marker as code. |
| `TEMPO-ACCOUNT-MARKER-INSTALL` |  |  |  | TIP-1107 |  | Only registration and migration install the marker. |
| `TEMPO-ACCOUNT-GRANT-DELEGATE` |  |  |  | TIP-1111 |  | A key-type-3 grant names a delegate other than the parent, outside the reserved spaces, without other code. |
| `TEMPO-ACCOUNT-MARKER-KEPT` |  |  |  | TIP-1107 |  | Nothing changes or clears the marker. |
| `TEMPO-VAL-APPEND-ONLY` |  |  |  |  | TEMPO-VAL2 | The V1 validator count never decreases. |
| `TEMPO-VAL-RECORD` |  |  |  |  | TEMPO-VAL2, TEMPO-VAL9, TEMPO-VAL10, TEMPO-VAL15, TEMPO-VAL16 | Every V1 validator in the array has a non-zero public key, matching address, sequential index and unique address in the array, and every live mapping entry sits at its index in the array. |
| `TEMPO-VAL-AUTHZ` |  |  |  |  | TEMPO-VAL1, TEMPO-VAL4, TEMPO-VAL5, TEMPO-VAL8, TEMPO-VAL13 | Only the V1 owner adds validators, changes statuses, transfers ownership or sets the DKG epoch, and only a registered validator calls updateValidator. |
| `TEMPO-VAL-CALL` |  |  |  |  | TEMPO-VAL2, TEMPO-VAL3, TEMPO-VAL6, TEMPO-VAL7, TEMPO-VAL9, TEMPO-VAL10, TEMPO-VAL11, TEMPO-VAL12, TEMPO-VAL14, TEMPO-VAL15, TEMPO-VAL16 | Each committed V1 call obeys its preconditions and the step's V1 storage changes match replaying its committed calls. |
| `TEMPO-VALV2-INIT-ONE-WAY` |  | T2 |  |  | TEMPO-VALV2-22 | Once ValidatorConfigV2 is initialized, it stays initialized and its initialization height never changes. |
| `TEMPO-VALV2-APPEND-ONLY` |  | T2 |  |  | TEMPO-VALV2-8, TEMPO-VALV2-17 | The V2 validator count never decreases. |
| `TEMPO-VALV2-DELETE-ONCE` |  | T2 |  |  | TEMPO-VALV2-9 | A deactivated V2 validator's deactivatedAtHeight never changes, and its record stays immutable. |
| `TEMPO-VALV2-HEIGHT` |  | T2 |  |  | TEMPO-VALV2-10 | Every V2 validator's deactivatedAtHeight is 0 or at least its addedAtHeight, and validators added at a positive block height record a positive addedAtHeight (except the rotated-out copy of a genesis validator deactivated at the current block). |
| `TEMPO-VALV2-INDEX` |  | T2 |  |  | TEMPO-VALV2-14 | Every V2 validator's stored index equals its position in the validators array. |
| `TEMPO-VALV2-ACTIVE-SUBSET` |  | T2 |  |  | TEMPO-VALV2-15 | active_indices and each validator's active_idx backpointer form a bijection with the active validators. |
| `TEMPO-VALV2-ADDRESS-LOOKUP` |  | T2 |  |  | TEMPO-VALV2-6, TEMPO-VALV2-11, TEMPO-VALV2-18 | Every active V2 validator has a non-zero address uniquely mapped by addressToIndex to its slot, and every non-zero addressToIndex entry points to a validator with that address. |
| `TEMPO-VALV2-PUBKEY-LOOKUP` |  | T2 |  |  | TEMPO-VALV2-7, TEMPO-VALV2-12, TEMPO-VALV2-19, TEMPO-VALV2-24 | Every V2 validator has a non-zero valid Ed25519 public key uniquely mapped by pubkeyToIndex to its slot, and pubkeyToIndex entries are never cleared. |
| `TEMPO-VALV2-INGRESS-UNIQUE` |  | T2 |  |  | TEMPO-VALV2-13 | Every active V2 validator has a valid unique ingress endpoint marked active in activeIngressIps. |
| `TEMPO-VALV2-MIGRATION-BOUND` |  | T2 |  |  | TEMPO-VALV2-23 | While uninitialized, V2's validator count plus skipped migrations never exceeds the snapshotted V1 count and its validator count never exceeds V1's. |
| `TEMPO-VALV2-AUTHZ` |  | T2 |  |  | TEMPO-VALV2-1, TEMPO-VALV2-2, TEMPO-VALV2-5 | Each committed V2 call obeys its initialization gate and caller authorization (owner-only or owner-or-validator). |
| `TEMPO-VALV2-CALL` |  | T2 |  |  | TEMPO-VALV2-3, TEMPO-VALV2-4, TEMPO-VALV2-6, TEMPO-VALV2-7, TEMPO-VALV2-13, TEMPO-VALV2-16, TEMPO-VALV2-17, TEMPO-VALV2-20, TEMPO-VALV2-21, TEMPO-VALV2-22, TEMPO-VALV2-23, TEMPO-VALV2-24, TEMPO-VALV2-25 | Each committed V2 call obeys its preconditions, emits the matching event and matches the step's storage changes across config, counts, heights, records and lookup maps. |
| `TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS` |  |  |  |  |  | A revoked access key never spends. |
| `TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS` |  |  |  |  |  | An access key never spends at or past its expiry. |
| `TEMPO-KEYCHAIN-SPEND-LIMIT` |  |  |  |  |  | An access key with enforced limits never spends more than its remaining limit. |
| `TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY` |  |  |  |  |  | Blocked value claimed to a third party is claimed under a recovery authority the receiver's root or an admin key set. |
| `TEMPO-TX-GAS-LIMIT` |  |  |  |  |  | A transaction never spends more gas than its gas limit. |
| `TEMPO-BLOCK-GAS-MONOTONIC` |  |  |  |  |  | A block's receipts never lower its cumulative gas used. |
| `TEMPO-STORAGE-LAYOUT` |  |  |  |  |  | Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and a step sets no bits of a field's own slot or a mapping's value outside its fields. |

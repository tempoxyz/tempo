# Tempo invariants

Generated from each check's metadata by `the_catalog_lists_every_check`. No harness runs `TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS`, `TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS`, `TEMPO-KEYCHAIN-SPEND-LIMIT`, `TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY` yet.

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
| `TEMPO-ACCOUNT-SIGNER-REGISTERED` |  |  |  | TIP-1107 |  | Every configurable signer has a commitment afterwards. |
| `TEMPO-ACCOUNT-QUORUM-COMMITMENT` |  |  |  | TIP-1107 |  | A quorum matches its account's commitment, or derives its address. |
| `TEMPO-ACCOUNT-UPDATE-QUORUM` |  |  |  | TIP-1107 |  | Owner updates are signed directly by the account's quorum. |
| `TEMPO-ACCOUNT-UPDATE-VERSION` |  |  |  | TIP-1107 |  | Each owner update keeps the salt and bumps the version by one. |
| `TEMPO-ACCOUNT-UPGRADE-ROOT` |  |  |  | TIP-1113 |  | Migration is signed by the sender's own original key, without an authorization list. |
| `TEMPO-ACCOUNT-UPGRADE-FRESH` |  |  |  | TIP-1113 |  | Only an account without a commitment migrates. |
| `TEMPO-ACCOUNT-UPGRADE-CONFIG` |  |  |  | TIP-1113 |  | Migration stores the version-1 configuration's hash under the upgrade salt. |
| `TEMPO-ACCOUNT-ROOT-KEY-RETIRED` |  | T14 |  | TIP-1113 |  | An ordinary signature is never authority for an account with a commitment. |
| `TEMPO-ACCOUNT-FAILED-ROLLBACK` |  |  |  | TIP-1107 |  | A failed transaction keeps no owner update or migration, only registration. |
| `TEMPO-ACCOUNT-DERIVED-ADDRESS` |  |  |  | TIP-1107 |  | A registering account's address is outside the reserved address spaces. |
| `TEMPO-ACCOUNT-MARKER` |  |  |  | TIP-1107 |  | An account with a commitment has the 0xef marker as code. |
| `TEMPO-ACCOUNT-MARKER-INSTALL` |  |  |  | TIP-1107 |  | Only registration and migration install the marker. |
| `TEMPO-ACCOUNT-MARKER-KEPT` |  |  |  | TIP-1107 |  | Nothing changes or clears the marker. |
| `TEMPO-ACCOUNT-CONFIG-RULES` |  |  |  | TIP-1107 |  | Every carried or announced configuration passes the configuration rules. |
| `TEMPO-ACCOUNT-FORK-GATED` |  |  | T14 | TIP-1111 |  | Before T14, no configurable signatures or key-type-3 grants. |
| `TEMPO-ACCOUNT-GRANT-SIGNER` |  | T14 |  | TIP-1111 |  | An inline grant is signed by its parent's own key or quorum, or by an admin key the parent already had that also signs the transaction. |
| `TEMPO-ACCOUNT-ACCESS-KEY-TYPE` |  | T14 |  | TIP-1111 |  | An access key signs as the key type its grant stores, except that a configurable signature may use an ordinary grant whose key ID already has a commitment. |
| `TEMPO-ACCOUNT-GRANT-AUTHORITY` |  | T14 |  | TIP-1111 |  | Grants change only in the parent's own transactions, by its key or quorum, and never as an admin key. |
| `TEMPO-ACCOUNT-GRANT-DELEGATE` |  |  |  | TIP-1111 |  | A key-type-3 grant names a delegate other than the parent, outside the reserved spaces, without other code. |
| `TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS` |  |  |  |  |  | A revoked access key never spends. |
| `TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS` |  |  |  |  |  | An access key never spends at or past its expiry. |
| `TEMPO-KEYCHAIN-SPEND-LIMIT` |  |  |  |  |  | An access key with enforced limits never spends more than its remaining limit. |
| `TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY` |  |  |  |  |  | Blocked value claimed to a third party is claimed under a recovery authority the receiver's root or an admin key set. |
| `TEMPO-TX-GAS-LIMIT` |  |  |  |  |  | A transaction never spends more gas than its gas limit. |
| `TEMPO-ACCOUNT-SENDER-QUORUM` |  |  |  | TIP-1107 |  | The transaction's own configurable signature names its sender. |
| `TEMPO-ACCOUNT-GRANT-TYPE` |  | T14 |  | TIP-1111 |  | An access key using a grant made in the same transaction signs as the grant's key type. |
| `TEMPO-ACCOUNT-QUORUM-WEIGHT` |  |  |  | TIP-1107 |  | Approvals are ascending owners that reach the threshold and fall below it without any one. |
| `TEMPO-ACCOUNT-APPROVAL-BOUNDS` |  |  |  | TIP-1107 |  | 1 to 8 approvals, each at most 2,049 bytes. |
| `TEMPO-BLOCK-GAS-MONOTONIC` |  |  |  |  |  | A block's receipts never lower its cumulative gas used. |
| `TEMPO-STORAGE-LAYOUT` |  |  |  |  |  | Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and a step sets no bits of a field's own slot or a mapping's value outside its fields. |
| `TEMPO-ZONE-ACCOUNT-COMMITMENT-MIRROR` |  | T14 |  | TIP-1154 |  | Every commitment the zone reads is Tempo's at the zone's anchor. |
| `TEMPO-ZONE-ACCOUNT-INELIGIBLE` |  | T14 |  | TIP-1154 |  | A reserved address or an account with zone code reads no commitment from Tempo. |
| `TEMPO-ZONE-ACCOUNT-MARKER-CALL` |  | T14 |  | TIP-1154 |  | An eligible account answers as the account marker exactly when Tempo holds a commitment for it at the anchor. |
| `TEMPO-ZONE-ACCOUNT-ANCHOR-ADVANCE` |  | T14 |  | TIP-1154 |  | Only a system transaction moves the anchor, forward, to the last Tempo block it finalized. |
| `TEMPO-ZONE-ACCOUNT-COMMITMENT-ANCHORED` |  | T14 |  | TIP-1154 |  | While the anchor stays, no step changes a commitment or the account marker. |
| `TEMPO-ZONE-ACCOUNT-NO-WRITE` |  | T14 |  | TIP-1154 |  | A zone never writes a commitment: the precompile emits no configuration event. |
| `TEMPO-ZONE-ACCOUNT-PERMIT-RETIRED` |  | T14 |  | TIP-1154 |  | A permit's owner has no Tempo commitment at the anchor, whose root key it would have retired. |
| `TEMPO-ZONE-ACCOUNT-NO-AUTHORIZATION-LIST` |  | T14 |  | TIP-1154 |  | No zone transaction carries an authorization list. |
| `TEMPO-ZONE-ACCOUNT-QUORUM-COMMITMENT` |  | T14 |  | TIP-1154 |  | A configurable-account signature matches Tempo's commitment at the anchor, or derives its unregistered account at version zero. |
| `TEMPO-ZONE-ACCOUNT-ROOT-KEY-RETIRED` |  | T14 |  | TIP-1154 |  | An ordinary signature never authorizes for an account with a Tempo commitment at the anchor. |
| `TEMPO-ZONE-ACCOUNT-STATE-CLEAN` |  | T14 |  | TIP-1154 |  | Zone state never stores a commitment or the account marker. |
| `TEMPO-ZONE-ACCOUNT-CODE-SERVED` |  | T14 |  | TIP-1154 |  | The zone serves the marker for an eligible account without code that has a Tempo commitment, its stored code otherwise. |

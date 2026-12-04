# Tempo invariants

Generated from each check's metadata by `the_catalog_lists_every_check`.

| ID | Severity | Since | Until | Spec | Covers | Invariant |
|---|---|---|---|---|---|---|
| `TEMPO-TIP20-SUPPLY-BALANCES` |  |  |  |  |  | A token's total supply moves by exactly the sum of its balances' moves. |
| `TEMPO-TIP20-TRANSFER-EVENTS` |  |  |  |  |  | Each balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns, never leaving `U256` between them. |
| `TEMPO-TIP20-SUPPLY-CAP` |  |  |  |  |  | A token's total supply never exceeds its supply cap. |
| `TEMPO-TIP20-ROLE-AUTHZ` |  |  |  |  |  | Only an account holding a token's role calls the token directly for what the role gates: mint, pause, unpause, burnBlocked and burnAt. |
| `TEMPO-TIP403-COUNTER` |  |  |  |  | TEMPO-REG1, TEMPO-REG2, TEMPO-REG15 | The policy ID counter never decreases, starts at 2, and grows by one for each policy created, assigning sequential IDs from its prior value. |
| `TEMPO-TIP403-IMMUTABLE` |  |  |  |  | TEMPO-REG16, TEMPO-REG17, TEMPO-REG18, TEMPO-1015-2 | Built-in policies 0 and 1 and uncreated policy IDs are never written, a policy's type never changes once created, and a compound policy keeps zero admin, immutable sub-policies, and no membership entries. |
| `TEMPO-TIP403-COMPOUND-REFS` |  | T2 |  | TIP-1015 | TEMPO-1015-1, TEMPO-1015-3, TEMPO-1015-6 | Every compound policy references only existing built-in (0 or 1) or simple (whitelist or blacklist) sub-policies, never a compound or uncreated policy. |
| `TEMPO-TIP403-SET-EVENTS` |  |  |  |  | TEMPO-REG5, TEMPO-REG8, TEMPO-REG9, TEMPO-REG10, TEMPO-REG19 | Every change to a policy's membership set matches its `WhitelistUpdated` or `BlacklistUpdated` events, using only the event kind that matches the policy's type. |
| `TEMPO-TIP403-ADMIN-EVENTS` |  |  |  |  | TEMPO-REG4, TEMPO-REG6 | Every policy admin change matches its `PolicyAdminUpdated` events. |
| `TEMPO-TIP403-CALL` |  |  |  |  | TEMPO-REG1, TEMPO-REG2, TEMPO-REG4, TEMPO-REG5, TEMPO-REG6, TEMPO-REG7, TEMPO-REG8, TEMPO-REG9, TEMPO-REG10, TEMPO-1015-1, TEMPO-1015-2, TEMPO-1015-3, TEMPO-1015-6 | Each committed policy creation returns its created ID and emits its creation, initial-account and admin events, and each admin, whitelist or blacklist update is called by the policy's current admin, matches its policy type, and emits its matching event. |
| `TEMPO-TIP403-BUILTINS` |  |  |  |  | TEMPO-REG11, TEMPO-REG12, TEMPO-REG13 | Built-in policies 0 and 1 always exist, policy 0 always rejects non-exempt accounts, and policy 1 always allows. |
| `TEMPO-TIP403-POLICY-VIEWS` |  |  |  |  | TEMPO-REG3, TEMPO-REG4, TEMPO-REG14 | Every created policy exists with simple policy metadata (`policyData`) matching storage, `policyIdCounter` agrees with storage, and policy IDs at or above the counter do not exist. |
| `TEMPO-TIP403-COMPOUND-VIEWS` |  | T2 |  | TIP-1015 | TEMPO-1015-2, TEMPO-1015-3 | From T2, every created compound policy's `policyData` (with zero admin) and `compoundPolicyData` agree with storage. |
| `TEMPO-TIP403-NO-COMPOUND-PRE-T2` |  |  | T2 | TIP-1015 |  | Before T2, no stored policy record has `PolicyType::COMPOUND`. |
| `TEMPO-TIP403-NON-EXISTENT-AUTH` |  |  | T2 |  | TEMPO-REG20 | Before T2, `isAuthorized` returns false for non-existent policy IDs. |
| `TEMPO-TIP403-NON-EXISTENT-REVERT` |  | T2 |  | TIP-1015 | TEMPO-REG20 | From T2, `isAuthorized` reverts with `PolicyNotFound` for non-existent policy IDs. |
| `TEMPO-TIP403-AUTH-SET` |  |  |  |  | TEMPO-REG5, TEMPO-REG8, TEMPO-REG9, TEMPO-REG19 | For simple policies, `isAuthorized` matches stored membership: whitelists allow members and blacklists reject members. |
| `TEMPO-TIP403-SIMPLE-EQUIV` |  | T2 |  | TIP-1015 | TEMPO-1015-4 | From T2, built-in and simple policies return the same result across `isAuthorized`, `isAuthorizedSender`, `isAuthorizedRecipient`, and `isAuthorizedMintRecipient`. |
| `TEMPO-TIP403-AUTH-EQUIV` |  | T2 |  | TIP-1015 | TEMPO-1015-5 | From T2, `isAuthorized(p, u)` equals `isAuthorizedSender(p, u) && isAuthorizedRecipient(p, u)`. |
| `TEMPO-TIP403-COMPOUND-DELEGATION` |  | T2 |  | TIP-1015 | TEMPO-1015-6 | From T2, a compound policy's sender, recipient, and mint-recipient checks delegate to `isAuthorized` on its respective sub-policies, including built-ins 0 and 1. |
| `TEMPO-TIP403-REJECT-MUTATION` |  |  |  |  | TEMPO-REG7, TEMPO-REG10, TEMPO-REG17, TEMPO-REG18 | Non-admins cannot change a policy's admin, wrong-type whitelist/blacklist updates revert with `IncompatiblePolicyType`, and built-in policies (0 and 1) reject admin and membership mutations. |
| `TEMPO-TIP403-REJECT-COMPOUND` |  | T2 |  | TIP-1015 | TEMPO-1015-1, TEMPO-1015-2, TEMPO-1015-3 | From T2, compound policies reject admin and membership mutations, and `createCompoundPolicy` reverts with `PolicyNotSimple` when referencing a compound policy and `PolicyNotFound` when referencing a non-existent policy. |
| `TEMPO-TIP403-REWARD-DISTRIBUTE` |  |  | T7 | TIP-1015 | TEMPO-1015-7 | Before T7, a committed `distributeReward` requires the caller to be authorized as sender and the token contract as recipient under the token's transfer policy. |
| `TEMPO-TIP403-REWARD-CLAIM-PRE-T9` |  |  | T9 | TIP-1015 | TEMPO-1015-8 | Before T9, a committed `claimRewards` requires the token contract to be authorized as sender and the claimer as recipient under the token's legacy transfer policy. |
| `TEMPO-TIP403-REWARD-CLAIM` |  | T9 |  | TIP-1015 | TEMPO-1015-8 | From T9, a committed `claimRewards` requires the token contract to be authorized as sender and the claimer as recipient under the token's transfer policy. |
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
| `TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS` |  |  |  |  |  | A revoked access key never spends. |
| `TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS` |  |  |  |  |  | An access key never spends at or past its expiry. |
| `TEMPO-KEYCHAIN-SPEND-LIMIT` |  |  |  |  |  | An access key with enforced limits never spends more than its remaining limit. |
| `TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY` |  |  |  |  |  | Blocked value claimed to a third party is claimed under a recovery authority the receiver's root or an admin key set. |
| `TEMPO-TX-GAS-LIMIT` |  |  |  |  |  | A transaction never spends more gas than its gas limit. |
| `TEMPO-BLOCK-GAS-MONOTONIC` |  |  |  |  |  | A block's receipts never lower its cumulative gas used. |
| `TEMPO-STORAGE-LAYOUT` |  |  |  |  |  | Every slot a step changes in a protocol contract belongs to a field of the contract's storage layout, and a step sets no bits of a field's own slot or a mapping's value outside its fields. |

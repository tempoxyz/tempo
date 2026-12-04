# Tempo invariants

Generated from each check's metadata by `the_catalog_lists_every_check`.

| ID | Severity | Since | Until | Spec | Covers | Invariant |
|---|---|---|---|---|---|---|
| `TEMPO-TIP20-SUPPLY-BALANCES` |  |  |  |  | TEMPO-TIP20 | A token's total supply moves by exactly the sum of its balances' moves. |
| `TEMPO-TIP20-TRANSFER-EVENTS` |  |  |  |  | TEMPO-TIP1, TEMPO-TIP2, TEMPO-TIP6, TEMPO-TIP8, TEMPO-TIP9, TEMPO-TIP18 | Each balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns, never leaving `U256` between them. |
| `TEMPO-TIP20-PERMIT-NONCE-MONOTONIC` |  |  |  |  | TEMPO-TIP31 | A token's permit nonce for an account only ever increases. |
| `TEMPO-TIP20-LOGO-URI-PRE-T5` |  |  | T5 | TIP-1026 |  | Before T5, a step never writes a token's logo URI slot. |
| `TEMPO-TIP20-OPTED-IN-FROZEN` |  | T8 |  |  |  | From T8, a token's opted-in supply never changes. |
| `TEMPO-TIP20-SUPPLY-CAP` |  |  |  |  | TEMPO-TIP7, TEMPO-TIP22 | A token's total supply never exceeds its supply cap. |
| `TEMPO-TIP20-OPTED-IN-SUPPLY` |  |  | T8 |  | TEMPO-TIP19 | Before T8, a token's opted-in supply never exceeds its total supply. |
| `TEMPO-TIP20-QUOTE-GRAPH` |  |  |  |  | TEMPO-FAC7, TEMPO-FAC12 | A token's quote token chain is acyclic, and a USD token's quote token is also USD. |
| `TEMPO-TIP20-LOGO-URI` |  | T5 |  | TIP-1026 | TEMPO-1026-1 | From T5, a token's logo URI is at most 256 bytes and either empty or uses an allowed scheme. |
| `TEMPO-TIP20-ROLE-AUTHZ` |  |  |  |  | TEMPO-TIP26, TEMPO-TIP27, TEMPO-TIP28, TEMPO-TIP29 | Only an account holding a token's role calls the token directly for what the role gates: mint, burn, pause, unpause, burnBlocked, burnAt, setSupplyCap, setLogoURI, changeTransferPolicyId and quote token updates. |
| `TEMPO-TIP20-ALLOWANCE` |  |  |  |  | TEMPO-TIP3, TEMPO-TIP4, TEMPO-TIP5, TEMPO-TIP36 | Each allowance changes only through `approve`, `permit`, `transferFrom` and `transferFromWithMemo`: approvals and permits set it and emit `Approval`, finite allowances fall by each transfer's amount, and `U256::MAX` allowances stay unchanged. |
| `TEMPO-TIP20-PERMIT` |  | T2 |  |  | TEMPO-TIP32, TEMPO-TIP33, TEMPO-TIP34, TEMPO-TIP35 | From T2, each committed `permit` has `deadline >= block.timestamp`, recovers `owner` from the EIP-712 permit digest for the owner's current nonce, and increments `permit_nonces[owner]` by one, while nonces change only on committed permits. |
| `TEMPO-TIP20-PAUSE` |  |  |  |  | TEMPO-TIP17 | No transfer or active reward call commits while a token is paused (nor mint, burn, `burnBlocked` or `burnAt` from T3), and `paused` changes only through `pause` and `unpause`. |
| `TEMPO-TIP20-POLICY` |  |  |  |  | TEMPO-TIP16, TEMPO-TIP23 | Committed transfers, mints, reward calls and `burnBlocked` obey the token's TIP-403 transfer policy: transfer senders and recipients are authorized, and `burnBlocked` targets are blocked from sending. |
| `TEMPO-TIP20-PROTECTED-BURN` |  |  |  |  | TEMPO-TIP24 | Neither `burnBlocked` nor `burnAt` ever commits on a protected system custody address. |
| `TEMPO-TIP20-CALL` |  |  |  |  | TEMPO-TIP1, TEMPO-TIP2, TEMPO-TIP6, TEMPO-TIP8, TEMPO-TIP9, TEMPO-TIP23 | Each committed transfer, mint, burn, `burnBlocked`, `burnAt`, `setSupplyCap`, `setLogoURI`, `changeTransferPolicyId`, `setNextQuoteToken` and `completeQuoteTokenUpdate` returns its expected value and emits the matching events. |
| `TEMPO-TIP20-OPTED-IN-STEP` |  |  | T8 |  | TEMPO-TIP11, TEMPO-TIP25 | Before T8, a token's opted-in supply moves by exactly the net change in balances held by opted-in accounts. |
| `TEMPO-TIP20-REWARD-CALL` |  |  | T7 |  | TEMPO-TIP10, TEMPO-TIP12, TEMPO-TIP13, TEMPO-TIP25 | Before T7, `setRewardRecipient` updates the caller's reward recipient and emits `RewardRecipientSet`, and `distributeReward` transfers a nonzero amount to the token, emits `RewardDistributed` and raises `globalRewardPerToken` by `amount * 1e18 / optedInSupply`. |
| `TEMPO-TIP20-REWARD-DISABLED` |  | T7 |  |  |  | From T7, `setRewardRecipient` and `distributeReward` are no-ops, and neither `globalRewardPerToken` nor any account's `rewardRecipient` changes. |
| `TEMPO-TIP20-CLAIM-REWARDS` |  |  |  |  | TEMPO-TIP14, TEMPO-TIP15 | Each committed `claimRewards` transfers its returned amount from the token's balance to the caller, bounded by the token's balance and the caller's owed rewards. |
| `TEMPO-TIP20-FACTORY-CREATE` |  |  |  |  | TEMPO-FAC1, TEMPO-FAC2, TEMPO-FAC3, TEMPO-FAC4, TEMPO-FAC5, TEMPO-FAC6, TEMPO-FAC7, TEMPO-FAC8, TEMPO-FAC11, TEMPO-FAC12 | Each committed `createToken` deploys to `compute_tip20_address(caller, salt)` outside the reserved range at an empty address with a valid deployed quote token (USD for USD tokens), emits `TokenCreated`, initializes metadata, and for the 7-arg overload sets and announces a valid `logoURI`. |
| `TEMPO-TIP20-FACTORY-VIEWS` |  |  |  |  | TEMPO-FAC8, TEMPO-FAC9, TEMPO-FAC10 | Committed `getTokenAddress(sender, salt)` calls return `compute_tip20_address(sender, salt)` outside the reserved range, and `isTIP20(token)` matches whether `token` has the TIP-20 prefix and deployed code. |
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

# Tempo invariants

Generated from each check's metadata by `the_catalog_lists_every_check`. No harness runs `TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY` yet.

| ID | Severity | Since | Until | Spec | Covers | Invariant |
|---|---|---|---|---|---|---|
| `TEMPO-TIP20-SUPPLY-BALANCES` |  |  |  |  | TEMPO-TIP20 | A token's total supply moves by exactly the sum of its balances' moves. |
| `TEMPO-TIP20-TRANSFER-EVENTS` |  |  |  |  | TEMPO-TIP1, TEMPO-TIP2, TEMPO-TIP6, TEMPO-TIP8, TEMPO-TIP9, TEMPO-TIP18 | Each balance moves by exactly the step's `Transfer` events into and out of it, and the supply by its mints and burns, never leaving `U256` between them. |
| `TEMPO-TIP20-PERMIT-NONCE-MONOTONIC` |  |  |  |  | TEMPO-TIP31 | A token's permit nonce for an account only ever increases. |
| `TEMPO-TIP20-LOGO-URI-PRE-T5` |  |  | T5 | TIP-1026 |  | Before T5, a step never writes a token's logo URI slot. |
| `TEMPO-TIP20-OPTED-IN-FROZEN` |  | T8 |  |  |  | From T8, a token's opted-in supply never changes. |
| `TEMPO-TIP20-ZONE-DEPOSIT-CREDIT` |  | T15 |  | TIP-1094 | TIP-1094-2 | From T15, no step raises a token balance of a zone deposit address. |
| `TEMPO-TIP20-ZONE-DEPOSIT-INTERCEPT` |  | T15 |  | TIP-1094 | TIP-1094-2 | From T15, each committed TIP-20 transfer to a zone deposit address makes exactly one committed `depositVirtual` call on that zone's portal, carrying its originator, amount, deposit address and memo, and no mint to a deposit address commits. |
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
| `TEMPO-FEE-CUSTODY` |  |  |  |  | TEMPO-FEE5, TEMPO-AMM13 | The fee manager's holdings of each token never fall by more than what it owes in it (its pools' reserves and the fees it collected), so they keep covering what it owes. |
| `TEMPO-AMM-POOL-PAIR` |  |  |  |  |  | Every pool a step writes is of a pair of the chain's tokens. |
| `TEMPO-AMM-POOL-SHAPE` |  |  |  |  | TEMPO-AMM15, TEMPO-AMM30 | A pool is uninitialized (no LP supply or reserves) or has at least the locked minimum LP supply. |
| `TEMPO-AMM-LP-SUPPLY` |  |  |  |  | TEMPO-AMM14, TEMPO-AMM28 | The LP supply moves by exactly what the LP balances move, plus the locked minimum when a pool is initialized. |
| `TEMPO-AMM-POOL-FLOW` |  |  |  |  | TEMPO-AMM1, TEMPO-AMM2, TEMPO-AMM4, TEMPO-AMM5, TEMPO-AMM6, TEMPO-AMM9, TEMPO-AMM10, TEMPO-AMM11, TEMPO-AMM18, TEMPO-AMM19, TEMPO-AMM22, TEMPO-AMM23, TEMPO-AMM25, TEMPO-AMM26, TEMPO-FEE6 | A pool's reserves and LP supply move exactly as its `Mint`, `Burn` and `RebalanceSwap` events say, in order and at the AMM's rates, and then by at most one fee swap at `M`. |
| `TEMPO-AMM-LP-BALANCE` |  |  |  |  | TEMPO-AMM3, TEMPO-AMM7 | Each LP balance of a pool moves by exactly the liquidity its `Mint`s gave and its `Burn`s took, in order, and never burns more than it holds. |
| `TEMPO-FEE-DISTRIBUTE` |  |  |  |  | TEMPO-FEE3, TEMPO-FEE4, TEMPO-AMM29 | Distributing a validator's collected fees in a token pays them in full and zeroes them, and nothing else lowers them. |
| `TEMPO-FEE-SETTLE` |  |  |  |  | TEMPO-AMM31, TEMPO-AMM35, TEMPO-AMM36, TEMPO-AMM37, TEMPO-FEE7, TEMPO-FEE9, TEMPO-FEE11 | A transaction's fee swaps run only through its route, direct or through one intermediate, and add exactly what they pay out (or the fee itself in the validator's token) to the beneficiary's collected fees, which nothing else raises. |
| `TEMPO-FEE-ROUTE` |  |  |  |  | TEMPO-FEE8 | A fee swaps directly when the direct pool's validator reserve before the transaction covers what its most fee swaps to, and through the fee token's quote token only when it does not and both hops' reserves cover theirs. |
| `TEMPO-FEE-TOKEN-SET` |  |  |  |  | TEMPO-FEE1, TEMPO-FEE2 | A user's or validator's fee token changes only through its `UserTokenSet` or `ValidatorTokenSet` event, to the token that event names. |
| `TEMPO-FEE-CALL` |  |  |  |  | TEMPO-AMM5, TEMPO-AMM7, TEMPO-AMM8, TEMPO-AMM10, TEMPO-AMM11, TEMPO-AMM12, TEMPO-FEE1, TEMPO-FEE2 | Each committed `mint`, `burn`, `rebalanceSwap`, `setUserToken`, `setValidatorToken` and `distributeFees` emits exactly its one event, naming its caller and arguments, with the amounts it returned; a burn pays its amounts to `to`, a rebalance takes `amountIn` from its caller and pays `amountOut` to `to`, and a distribution emits `FeesDistributed` for every fee collected, or nothing when none were. |
| `TEMPO-FEE-TRANSIENT` |  |  |  |  | TEMPO-FEE13, TEMPO-FEE14 | No step writes the fee manager's transient fee swap reservations or two-hop intermediate to persistent storage. |
| `TEMPO-AMM-BURN-PRO-RATA` |  |  |  |  | TEMPO-AMM17 | A burn pays `liquidity * reserve / totalSupply` of each token, rounded down. |
| `TEMPO-AMM-EXIT` |  |  |  |  | TEMPO-AMM24 | An LP holder burning its whole position never halts or panics, and succeeds whenever neither token is paused and their transfer policies let it send and receive them and the fee manager send them. |
| `TEMPO-AMM-BLOCKED-BURN` |  |  |  |  | TEMPO-AMM32 | A burn never succeeds while a pool token's transfer policy forbids the fee manager sending it or the holder receiving it. |
| `TEMPO-AMM-BLOCKED-MINT` |  |  |  |  | TEMPO-AMM33 | An account the validator token's transfer policy forbids sending never mints LP with it, its mint reverting with an error rather than panicking or halting. |
| `TEMPO-DEX-CUSTODY` |  |  |  |  | TEMPO-DEX10 | The DEX holds, of each token, at least its users' internal balances of it plus its live orders' escrow in it. |
| `TEMPO-DEX-CUSTODY-STEP` |  | T1A |  |  |  | The DEX's holdings of each token never fall by more than what it owes in it. |
| `TEMPO-DEX-DUST` |  | T1A |  |  | TEMPO-DEX8 | A step raises what the DEX holds beyond what it owes, over all its tokens, by at most one unit per order it fills plus one per book each call fills them in, plus what transfers outside its calls paid it. |
| `TEMPO-DEX-ORDER-ID` |  | T1A |  |  | TEMPO-DEX1 | The next order ID only grows, and each order a step creates or places takes a distinct ID the step moved it past. |
| `TEMPO-DEX-ORDER-RECORD` |  | T1A |  |  |  | Every order record a step writes or links to decodes as a legacy, V1 or V2 order, or as none. |
| `TEMPO-DEX-LEVEL-LIQUIDITY` |  | T1A | T12 |  | TEMPO-DEX11 | Before T12, a level's total liquidity moves by exactly the remaining amounts of the orders entering, leaving or filling at it. |
| `TEMPO-DEX-ORDER-LINKS` |  | T1A |  |  | TEMPO-DEX14 | A live order rests at a level with orders, links to live orders of its level that link back to it, and has no previous order exactly when it heads its level and no next one exactly when it ends it. |
| `TEMPO-DEX-LEVEL-ENDS` |  | T1A |  |  | TEMPO-DEX11, TEMPO-DEX14, TEMPO-DEX16 | A level has a head exactly when it has a tail, and they are live orders of the level with no previous and no next order. |
| `TEMPO-DEX-BITMAP` |  | T1A |  |  | TEMPO-DEX15 | A level's bit in its side's bitmap is set exactly when the level has orders. |
| `TEMPO-DEX-BEST-TICK` |  | T1A |  |  | TEMPO-DEX12, TEMPO-DEX13 | A pair's best bid is the highest tick its bid bitmap marks, `i16::MIN` if none, and its best ask the lowest its ask bitmap marks, `i16::MAX` if none. |
| `TEMPO-DEX-FLIP-TICK` |  | T1A |  |  | TEMPO-DEX17 | A flip order flips at or beyond its tick: a bid at or above it, an ask at or below it. |
| `TEMPO-DEX-FLIP-TICK-STRICT` |  | T1A | T5 |  | TEMPO-DEX17 | Before T5, a flip order never flips at its own tick. |
| `TEMPO-DEX-CALL` |  | T1A |  |  | TEMPO-DEX2, TEMPO-DEX3, TEMPO-DEX4, TEMPO-DEX5, TEMPO-DEX6, TEMPO-DEX19 | Each committed `place` and `placeFlip` emits its `OrderPlaced` and stores the order it asked for, escrowing exactly its escrow; each `cancel` and `cancelStaleOrder` emits its `OrderCancelled`, deletes the order, the caller's own for `cancel`, and refunds its escrow to its maker; each swap stays within its `minAmountOut` or `maxAmountIn`, takes exactly its amount in and pays exactly its amount out; and each `withdraw` pays exactly its amount to the caller out of its internal balance. The order a call wrote and what it moved through internal balances are judged only when it is the step's only non-static call into the DEX. |
| `TEMPO-DEX-SWAP-PLACES` |  | T5 |  | TIP-1056 |  | From T5, a swap never emits `OrderPlaced`, nor moves the next order ID when it is the step's only DEX call: a flip order it fills flips in place under its ID. |
| `TEMPO-DEX-STALE-CANCEL` |  | T2 |  |  | TEMPO-DEX18 | Anyone can cancel a live order whose maker its escrow token's transfer policy blocks from sending, deleting it and refunding its escrow to the maker's internal balance. |
| `TEMPO-DEX-STALE-CANCEL-PAYOUT` |  | T4 |  |  | TEMPO-DEX18 | Anyone can cancel a live order whose maker its payout token's transfer policy blocks from receiving, deleting it and refunding its escrow to the maker's internal balance. |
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
| `TEMPO-ACCOUNT-ACCESS-KEY-TYPE` |  | T14 |  | TIP-1111 |  | An access key signs as the key type its grant stores, except that a configurable signature may use an ordinary grant whose key ID already has a commitment. |
| `TEMPO-ACCOUNT-MARKER` |  |  |  | TIP-1107 |  | An account with a commitment has the 0xef marker as code. |
| `TEMPO-ACCOUNT-MARKER-INSTALL` |  |  |  | TIP-1107 |  | Only registration and migration install the marker. |
| `TEMPO-ACCOUNT-MARKER-KEPT` |  |  |  | TIP-1107 |  | Nothing changes or clears the marker. |
| `TEMPO-ACCOUNT-CONFIG-RULES` |  |  |  | TIP-1107 |  | Every carried or announced configuration passes the configuration rules. |
| `TEMPO-ACCOUNT-FORK-GATED` |  |  | T14 | TIP-1111 |  | Before T14, no configurable signatures or key-type-3 grants. |
| `TEMPO-ACCOUNT-GRANT-SIGNER` |  | T14 |  | TIP-1111 |  | An inline grant is signed by its parent's own key or quorum, or by an admin key the parent already had that also signs the transaction. |
| `TEMPO-ACCOUNT-GRANT-AUTHORITY` |  | T14 |  | TIP-1111 |  | Grants change only in the parent's own transactions, by its key, quorum or an access key with its own address, and never as an admin key. |
| `TEMPO-ACCOUNT-GRANT-DELEGATE` |  |  |  | TIP-1111 |  | A key-type-3 grant names a delegate other than the parent, outside the reserved spaces, without other code. |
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
| `TEMPO-VALV2-ADDRESS-LOOKUP` |  | T2 |  |  | TEMPO-VALV2-6, TEMPO-VALV2-11, TEMPO-VALV2-18 | Every active V2 validator has an address uniquely mapped by addressToIndex to its slot, and every non-zero addressToIndex entry points to a validator with that address. |
| `TEMPO-VALV2-PUBKEY-LOOKUP` |  | T2 |  |  | TEMPO-VALV2-7, TEMPO-VALV2-12, TEMPO-VALV2-19, TEMPO-VALV2-24 | Every V2 validator has a non-zero valid Ed25519 public key uniquely mapped by pubkeyToIndex to its slot, and pubkeyToIndex entries are never cleared. |
| `TEMPO-VALV2-INGRESS-UNIQUE` |  | T2 |  |  | TEMPO-VALV2-13 | Every active V2 validator has a valid unique ingress endpoint marked active in activeIngressIps. |
| `TEMPO-VALV2-AUTHZ` |  | T2 |  |  | TEMPO-VALV2-1, TEMPO-VALV2-2, TEMPO-VALV2-5 | Each committed V2 call obeys its initialization gate and caller authorization (owner-only or owner-or-validator). |
| `TEMPO-VALV2-CALL` |  | T2 |  |  | TEMPO-VALV2-3, TEMPO-VALV2-4, TEMPO-VALV2-6, TEMPO-VALV2-7, TEMPO-VALV2-13, TEMPO-VALV2-16, TEMPO-VALV2-17, TEMPO-VALV2-20, TEMPO-VALV2-21, TEMPO-VALV2-22, TEMPO-VALV2-23, TEMPO-VALV2-24, TEMPO-VALV2-25 | Each committed V2 call obeys its preconditions, emits the matching event and matches the step's storage changes across config, counts, heights, records and lookup maps. |
| `TEMPO-VA-MASTER-IMMUTABLE` |  | T3 |  | TIP-1022 | TEMPO-VA2 | A registered virtual-address master ID is never overwritten or cleared, and only a valid master address is stored. |
| `TEMPO-VA-MASTER-ZONE-DEPOSIT` |  | T15 |  | TIP-1022 | TEMPO-VA2 | From T15, a reserved zone deposit address is never registered as a virtual-address master. |
| `TEMPO-VA-REGISTER` |  | T3 |  | TIP-1022 | TEMPO-VA1, TEMPO-VA2 | Each committed `registerVirtualMaster` passes 32-bit PoW for a valid master, returns and stores the derived `masterId` without collision, emits `MasterRegistered`, and nothing else writes the registry. |
| `TEMPO-VA-ZERO-BALANCE` |  | T3 |  | TIP-1022 | TEMPO-VA10 | A virtual address never gains a TIP-20 balance. |
| `TEMPO-VA-FORWARD-CALL` |  | T3 |  | TIP-1022 | TEMPO-VA6, TEMPO-VA7, TEMPO-VA8, TEMPO-VA9, TEMPO-VA11, TEMPO-VA12, TEMPO-VA13 | Each committed TIP-20 transfer or mint to a virtual address resolves to a registered master, returns true when boolean, and emits the two-hop, memo and mint events (or diverts to the receive policy guard for the master). |
| `TEMPO-VA-ALLOWANCE` |  | T3 |  | TIP-1022 | TEMPO-VA8 | Each `transferFrom` and `transferFromWithMemo` to a virtual address decrements finite allowance by its amount and leaves infinite allowance unchanged. |
| `TEMPO-VA-POLICY-REJECT` |  | T3 |  | TIP-1022 | TEMPO-VA15 | TIP-403 policy operations reject virtual addresses and never store one as a policy member or receive-policy account. |
| `TEMPO-VA-REWARD-STORAGE` |  | T3 |  | TIP-1022 | TEMPO-VA16 | A virtual address is never stored as a TIP-20 reward recipient, and a committed `setRewardRecipient` to a virtual alias emits no logs. |
| `TEMPO-VA-REWARD-REJECT` |  | T3 | T7 | TIP-1022 | TEMPO-VA16 | Before T7, `setRewardRecipient` rejects virtual addresses. |
| `TEMPO-VA-DECODE` |  | T3 |  | TIP-1022 | TEMPO-VA3, TEMPO-VA5 | `isVirtualAddress` and `decodeVirtualAddress` round-trip every virtual address and return false/zero with passthrough `resolveRecipient` for non-virtual addresses. |
| `TEMPO-VA-RESOLVE` |  | T3 |  | TIP-1022 | TEMPO-VA4, TEMPO-VA6 | `getMaster`, `resolveVirtualAddress` and `resolveRecipient` agree with registry storage, resolving registered virtual aliases to their master and reverting with `VirtualAddressUnregistered` on unregistered ones. |
| `TEMPO-VA-POLICY-ON-MASTER` |  | T3 |  | TIP-1022 | TEMPO-VA14 | A committed TIP-20 transfer or mint to a virtual address is authorized under the token's transfer policy for the resolved master. |
| `TEMPO-VA-POLICY-PROBE` |  | T3 |  | TIP-1022 | TEMPO-VA15 | `createPolicyWithAccounts` reverts with `VirtualAddressNotAllowed` and leaves `policyIdCounter` unchanged when given a virtual address. |
| `TEMPO-VA-BLOCKED-MASTER` |  | T3 |  | TIP-1022 | TEMPO-VA14 | A transfer to a virtual address whose resolved master is forbidden by the token's transfer policy reverts with `PolicyForbids`. |
| `TEMPO-VA-REWARD-REJECT-PROBE` |  | T3 | T7 | TIP-1022 | TEMPO-VA16 | Before T7, `setRewardRecipient` reverts with `InvalidRecipient` when passed a virtual address. |
| `TEMPO-VA-REWARD-NOOP-PROBE` |  | T7 |  | TIP-1022 | TEMPO-VA16 | From T7, `setRewardRecipient` with a virtual address leaves `rewardRecipient` and `optedInSupply` unchanged. |
| `TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS` |  |  |  |  |  | A revoked access key never spends. |
| `TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS` |  |  |  |  |  | An access key never spends at or past its expiry. |
| `TEMPO-KEYCHAIN-SPEND-LIMIT` |  |  |  |  |  | An access key with enforced limits never spends more than its remaining limit. |
| `TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY` |  |  |  |  |  | Blocked value claimed to a third party is claimed under a recovery authority the receiver's root, or before T14 an admin key, set. |
| `TEMPO-SV-VERIFY` |  | T3 |  | TIP-1020 | SV1 | A valid Tempo signature recovers to the same signer as transaction validation, and `verify` returns whether that signer matches. |
| `TEMPO-SV-LOW-S` |  | T3 |  | TIP-1020 | SV2 | Signatures with high `s` (`s > n/2`) for secp256k1, P256 or WebAuthn revert on both `recover` and `verify`. |
| `TEMPO-SV-SIZE` |  | T3 |  | TIP-1020 | SV3 | Wrong-sized signatures, empty signatures and oversized calldata revert with `InvalidFormat`. |
| `TEMPO-SV-REVERT` |  | T3 |  | TIP-1020 | SV4 | Invalid signatures revert with `InvalidFormat` or `InvalidSignature`, never returning a signer or an unknown error. |
| `TEMPO-SV-TYPE` |  | T3 |  | TIP-1020 | SV6 | Non-65-byte signatures with an unknown type prefix revert with `InvalidFormat`. |
| `TEMPO-SV-KEYCHAIN-REJECT` |  | T3 |  | TIP-1020 | SV7 | Non-65-byte signatures with a keychain prefix (`0x03` or `0x04`) revert with `InvalidFormat` on `recover` and `verify`. |
| `TEMPO-CR-COMMITMENT-FIXED` |  |  |  | TIP-1166 | TIP-1166-1 | A channel's opening-commitment flag never changes while the channel exists. |
| `TEMPO-CR-STATE-BITS` |  |  |  | TIP-1166 | TIP-1166-7 | A packed channel state's two flags are each 0 or 1 and its bits 240..255 are zero. |
| `TEMPO-CR-OPEN-COMMITMENT` |  |  |  | TIP-1166 | TIP-1166-3 | From T15 an open records the signer's nonzero configuration commitment, which its salt equals, in the channel's flag and an OpeningCommitmentRecorded event; before T15 it records none. |
| `TEMPO-CR-OPEN-PAYEE` |  | T15 |  | TIP-1094 |  | From T15 no committed open names a zone deposit address as its payee. |
| `TEMPO-CR-TOPUP-COMMITMENT` |  | T15 |  | TIP-1166 | TIP-1166-4 | From T15 a nonzero topUp succeeds only while the signer's configuration commitment equals the channel's opening commitment, or both are zero. |
| `TEMPO-CR-COMMITTED-VOUCHERS` |  | T15 |  | TIP-1166 | TIP-1166-5 | From T15 a channel opened with a configuration commitment accepts only configurable account (0x05) vouchers. |
| `TEMPO-CR-OPEN-LIVE` |  | T15 |  | TIP-1166 |  | From T15 an open reverts with SaltNotSignerCommitment only when the signer has a configuration commitment and the salt differs from it. |
| `TEMPO-CR-TOPUP-LIVE` |  | T15 |  | TIP-1166 |  | From T15 a nonzero topUp reverts with SignerConfigChanged or RootKeyRetired only when the signer's configuration commitment differs from the channel's opening commitment. |
| `TEMPO-CR-VOUCHER-LIVE` |  | T15 |  | TIP-1166 |  | From T15 a settle or close refuses a voucher with InvalidSignature only when TIP-1166's voucher table rejects it: a configurable account signature of the signer is accepted under the opening commitment, or at version 0 deriving the signer when there is none, and the signer's own signature only when there is none. |
| `TEMPO-ACCOUNT-UPDATE-LIVE` |  | T14 |  | TIP-1111 |  | An owner update the account's own quorum authorized reverts with a configuration error only when its current configuration is not the stored one or the next is invalid for the account. |
| `TEMPO-ACCOUNT-UPGRADE-LIVE` |  | T14 |  | TIP-1113 |  | A migration reverts with AccountHasCode only for an account with code, with AccountAlreadyConfigurable only for one with a commitment, and with InvalidConfig only for a configuration invalid for the account. |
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
| `TEMPO-ZONE-ACCOUNT-ACCESS-KEY-TYPE` |  | T14 |  | TIP-1154 |  | An access key signs as the key type its grant stores, except that a configurable signature may use an ordinary grant whose key ID has a Tempo commitment at the anchor. |
| `TEMPO-ZONE-ACCOUNT-STATE-CLEAN` |  | T14 |  | TIP-1154 |  | Zone state never stores a commitment or the account marker. |
| `TEMPO-ZONE-ACCOUNT-CODE-SERVED` |  | T14 |  | TIP-1154 |  | The zone serves the marker for an eligible account without code that has a Tempo commitment, its stored code otherwise. |
| `TEMPO-ZONE-IDENTITY-LIVE` |  | T15 |  | TIP-1180 |  | A ZoneIdentity call reverts with Unauthorized, UnknownOrg, InvalidAddress or AlreadyMember only when TIP-1180's permission model refuses it: the registrar creates orgs and replaces admins, an org's admin adds accounts in no org that may join, removes its members, sets its half of an edge between existing orgs other than 0, and sets its Tempo rules and nonzero readers. |
| `TEMPO-ZONE-TRANSFER-LIVE` |  | T15 |  | TIP-1180 |  | While ZoneIdentity is enforced, a transfer reverts with OrgPolicyForbids only when its sender or recipient is in org 0 or the edge between their orgs lacks a half for the token. |
| `TEMPO-ZONE-TRANSFER-ADMISSION` |  |  |  | TIP-1160 |  | A user transaction moves a TIP-20 between zone accounts only while ZoneIdentity is enforced at the anchor, never to a deposit address, and a nonzero amount only along an edge both orgs allow. |
| `TEMPO-ZONE-MINT-BURN-AUTHORITY` |  |  |  | TIP-1160 |  | Only the outbox burns, and a user transaction mints only the refunds the inbox pays out. |
| `TEMPO-ZONE-IDENTITY-AUTHORITY` |  | T15 |  | TIP-1180 |  | Only the registrar creates orgs and sets their admins, only an org's admin changes its members, Tempo rules and readers, and each org's admin only its own half of an edge. |
| `TEMPO-ZONE-IDENTITY-WELLFORMED` |  | T15 |  | TIP-1180 |  | The ZoneIdentity registry changes only with its events, numbers orgs in order with a nonzero admin, and each membership event leaves its account in the org it names. |
| `TEMPO-ZONE-WITHDRAWAL-REQUEST` |  |  |  | TIP-1094 |  | A withdrawal request takes the next index, burns its amount and fee, and names a nonzero fallback recipient. |
| `TEMPO-ZONE-WITHDRAWAL-DEPOSIT-ADDRESS` |  | T15 |  | TIP-1094 |  | A withdrawal request names neither a deposit address as Tempo recipient nor one as fallback. |
| `TEMPO-ZONE-WITHDRAWAL-RATE` |  |  |  | TIP-1094 |  | With a per-block withdrawal cap set, each user withdrawal request counts against its block, and no block admits more requests than the cap. |
| `TEMPO-ZONE-DEPOSIT-SETTLEMENT` |  |  |  | TIP-1094 |  | Each imported deposit-queue entry settles once: credited or parked with its own token and amount, refunded only when refused, parked only as a bounce-back, and never resolved once the sequencer rejected it. |
| `TEMPO-ZONE-DEPOSIT-ACCOUNTING` |  |  |  | TIP-1094 |  | An advanceTempo mints exactly what its settlement events credit and queues one fee-free Tempo refund for each imported deposit it did not credit. |
| `TEMPO-ZONE-BOUNCE-BACK-PARKING` |  |  |  | TIP-1094 |  | An advanceTempo that parks bounce-backs raises the inbox's held balance for each token and fallback recipient by exactly the amounts it parks for them. |
| `TEMPO-ZONE-WITHDRAWAL-IDENTITY` |  | T15 |  | TIP-1180 |  | While ZoneIdentity is enforced a withdrawal request goes only where the sender's org may withdraw, bounces back only along an edge the sender may pay, and commits the sender's org exactly when it reveals it with a callback; every other request commits org 0. |
| `TEMPO-ZONE-RESERVED-NO-CREDIT` |  | T15 |  | TIP-1160 |  | No zone transfer or mint credits ReceivePolicyGuard, a virtual address or a deposit address. |
| `TEMPO-ZONE-T15-PREDEPLOYS` |  | T15 |  | TIP-1160 |  | From T15 no zone step ends with code at the Permit2 or Multicall3 predeploys. |
| `TEMPO-ZONE-TRANSFER-LOCKED` |  |  | T15 | TIP-1160 |  | Before T15 every transfer-family call on a zone token reverts with Unauthorized. |
| `TEMPO-ZONE-TRANSFER-CALLS` |  | T15 |  | TIP-1160 |  | From T15 no transfer-family call on a zone token returns unless ZoneIdentity is enforced at the anchor. |
| `TEMPO-ZONE-PAUSE-MIRROR` |  | T15 |  | TIP-1160 |  | From T15 a zone token answers paused() with Tempo's flag for the token at the anchor. |
| `TEMPO-ZONE-MIRRORED-NO-WRITE` |  |  |  | TIP-1160 |  | A zone step never writes a TIP-20 paused slot or the TIP-403 registry, which the zone mirrors from Tempo. |
| `TEMPO-ZONE-DEPOSIT-KEYS` |  |  |  | TIP-1094 |  | An initialized deposit-address key never changes, and keys are initialized in version order, at most one per step, each with its VirtualAddressKeyInitialized event. |
| `TEMPO-ZONE-DEPOSIT-QUEUE` |  | T15 |  | TIP-1171 |  | From T15 an advanceTempo moves the processed deposit number by exactly the entries it imports, and leaves it between the portal's settled number and its deposit count at the anchor. |
| `TEMPO-ZONE-READ-SCOPE` |  |  |  | TIP-1180 |  | An account-scoped getter returns to a caller exactly when it is one of the accounts it reads or, from T15, ZoneIdentity lets it read one of them, or it is the zero caller of an inbox or outbox view. |
| `TEMPO-ZONE-FORGED-ADVANCE` |  |  |  | TIP-1094 |  | An advanceTempo that changes the header, deposits, decryptions or enabled tokens the sequencer read from Tempo reverts, except that one whose decryption proofs do not verify may refund those deposits and credits none. |
| `TEMPO-ZONE-CHECKPOINT-ONLY` |  |  |  | TIP-1096 |  | An advanceTempoHeaders advances the imported Tempo block number by exactly the headers it imports and leaves the processed deposit and token-enablement cursors unchanged. |
| `TEMPO-ZONE-T15-BOUNDARY` |  | T15 |  | TIP-1160 |  | A zone that crosses into T15 holds, at its first T15 block, the predeploy code of a zone started at T15. |
| `TEMPO-ZONE-OUTBOX-CONFIG` |  |  |  | TIP-1094 |  | The outbox's Tempo gas rate and withdrawal cap change only by the sequencer's setter calls, and the gas rate never exceeds the portal's maximum at the anchor. |
| `TEMPO-ZONE-WITHDRAWAL-PAUSE` |  |  |  | TIP-1094 |  | No withdrawal request is queued while the portal's pause at the anchor is active. |
| `TEMPO-ZONE-WITHDRAWAL-FEE` |  |  |  | TIP-1094 |  | A withdrawal request's fee is (50,000 + gasLimit) times the outbox's Tempo gas rate. |
| `TEMPO-ZONE-MASTER-REGISTRY` |  |  |  | TIP-1094 |  | The zone address registry assigns master IDs in order with one MasterRegistered each, stores each master's recipient and creator once and never rewrites them, writes and emits nothing for a request it already recorded, and stores a creator equal to the recipient as none. |
| `TEMPO-ZONE-T15-FORK-ORDER` |  |  |  | TIP-1094 |  | An advanceTempo importing a Tempo header at T15 runs in a zone block at T15, and one importing a header before T15 imports no virtual deposit. |

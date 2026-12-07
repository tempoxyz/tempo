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

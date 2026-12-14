# Zone forced withdrawals

A forced withdrawal requests the full liquid balance of one token from a Zone
account through Tempo L1, without a user L2 transaction or outbox allowance.
It still requires live Zone execution and settlement; it is not an exit path
when the operators stop running.

This crate provides payload encoding, root-signature authorization, and hashing
helpers. Stateful execution lives in the Zone inbox and outbox precompiles.

## Flow

1. **Request on L1.** The account signs an authorization and encrypts it with
   the Zone's published encryption key. `ZonePortal.requestForcedExit` collects
   the fee from the fee payer, pays the portal admin (or parks the
   fee for `claimForcedExitFees` if the admin can't receive it), and appends
   the request to the shared inbox. The fee payer may differ from the account.
   The queue is unbounded. Each forced request uses 14 of the 230 execution
   units available per full Zone block. Entries beyond that budget are hashed
   and deferred until the next block.
2. **Execute on the Zone.** The inbox verifies the decryption witness, decrypts
   the request, and checks authorization, the admission deadline, replay, and
   applicable policies. A successful request burns the account's full liquid
   balance at execution time and creates an ordinary withdrawal. If the debit
   reverts, or uses more than its tested upper bound `FORCED_EXIT_DEBIT_GAS`,
   it rolls back and the request is `DebitFailed`. A request that reaches a
   Zone not yet running forced-exit rules is `NotActivated` and is not
   decrypted. Rejected, empty, and inactive requests advance the inbox without
   a withdrawal; fatal execution errors roll back the transition. Every
   authenticated result emits a Zone-local `ForcedExitProcessed` event that
   only the account can read.
3. **Settle on L1.** The sequencer submits the inbox progress and ordinary
   withdrawal commitments through the existing quorum-attested batch path.
   There is no separate forced-withdrawal outcome array or public rejection
   status.
4. **Deliver or recover.** Ordinary withdrawal processing pays the L1 recipient.
   Failed delivery queues a bounce-back to the debited Zone account, using the
   existing pending-credit recovery path if policy prevents an immediate mint.
   The admission fee is not refunded.

## Activation

Forced exits require Tempo T16, which installs the forced-exit portal runtime on
Tempo L1 (`T16_ZONE_PORTAL_RUNTIME`). Historical portal runtimes remain in use
before T16 and do not support forced requests. After the fork, each portal's `forcedExitVersion`
storage value starts at 0 and `requestForcedExit` reverts with
`ForcedExitsNotActivated`. The portal admin enables admission by calling
`activateForcedExits()`, which irreversibly sets `forcedExitVersion` to 1 and emits
`ForcedExitsActivated`.

Zone execution processes a forced request only when the Zone block runs under the
forced-exit fork and the portal's `forcedExitVersion` is 1 at the imported Tempo
block. Otherwise the entry is consumed as `NotActivated`, with no decryption and
no nonce or principal effect, so Zones should schedule T16 before their portal
activates. The admin must activate only after the Zone node and prover are
upgraded; an older node cannot track forced entries in the deposit queue and
stalls on the first one.

## Status and usage

Production admission remains disabled until the coordinated hard fork is live and
the portal admin activates it. Native end-to-end tests use an explicitly activated
test portal.
The current L1 `Verifier` is a stub; execution-proof enforcement is not provided
by this implementation.

`cargo zone-xtask forced-withdraw --help` describes the client command.
It needs only L1 RPC. Its optional `--wait-for-processing` confirms settled inbox
progress, not successful payout.

By default, the authorizing account also pays the L1 admission fee, exposing its
address as the public fee payer. Use `--fee-payer-private-key` for a separate payer
to reduce that linkage. This does not guarantee anonymity: `--to` also defaults
to the authorizing account, and L1 delivery reveals the recipient and amount.

## Code

- [Codec and authorization](src/lib.rs)
- [L1 admission](../contracts/src/runtime/tempo/ZonePortal.sol)
- [Inbox execution](../precompiles/src/inbox/forced.rs) and
  [withdrawal construction](../precompiles/src/outbox/forced.rs)
- [Settlement](../sequencer/src/settlement.rs)
- [Native end-to-end tests](../node/tests/it/forced_exit_e2e.rs)

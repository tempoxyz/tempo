---
id: TIP-XXXX
title: Post-Quantum Encryption for Zone Deposits and Sender Reveals
description: Replace secp256k1 ECIES in Zones with ML-KEM-768, whose decapsulation the zone verifies onchain by re-encapsulation, without the sequencer's private key.
authors: Dan Cline
status: Draft
related: TIP-1094, TIP-1107, TIP-1171
protocolVersion: TBD
---

# TIP-XXXX: Post-Quantum Encryption for Zone Deposits and Sender Reveals

## Abstract

Zones hide deposit recipients and memos, and optional withdrawal sender reveals, with ECIES over secp256k1. Every ciphertext is published on Tempo forever, so an attacker who records them now can decrypt them all once a cryptographically relevant quantum computer exists. This TIP replaces ECIES for new deposits and sender reveals with ML-KEM-768 (FIPS 203) plus AES-256-GCM. The zone verifies decapsulation by having the sequencer reveal the KEM message and re-encapsulating it, which replaces the Chaum-Pedersen proof and needs no private key. Ciphertexts already on Tempo stay exposed: this TIP protects only what is encrypted after activation.

## Motivation

The confidentiality of a zone deposit lasts as long as the ciphertext is public, which is forever. Signatures only need to resist a quantum adversary from the day one exists; encryption needs to resist one from the day the ciphertext is published ("harvest now, decrypt later"). Shor's algorithm recovers the sequencer's secp256k1 private key from its public key and every deposit's ECDH shared secret from its ephemeral key, which reveals every hidden `to` and `memo` and every `(sender, txHash)` reveal. Each day encryption stays classical adds a day of deposits that will eventually be public.

Today's scheme ([Zones spec: Deposits](../zones/specs/spec.md#deposits), [Onchain Decryption Verification](../zones/specs/spec.md#onchain-decryption-verification)) has one property any replacement must keep: the zone decrypts onchain from a value the sequencer supplies with a proof, so the sequencer cannot redirect a deposit, no verifier holds the private key, and a failed deposit is attributable. Today the Chaum-Pedersen proof provides this. ML-KEM provides it without any proof: its Fujisaki-Okamoto transform makes the ciphertext a deterministic function of the encapsulation key and the KEM message, so anyone holding both can recompute the ciphertext and the shared secret and check them.

### Alternatives considered

| Option | Why not chosen |
|---|---|
| **Hybrid secp256k1 + ML-KEM-768** | Keeps classical security if ML-KEM is broken, at 33 extra bytes, but keeps two secrets per key, the Chaum-Pedersen verifier and a combiner in the consensus path. The classical half protects only against a classical break of a FIPS-standardized KEM, and gives no protection against the quantum adversary this TIP targets. |
| **ML-KEM-1024** | Category 5 security; ciphertext and key grow to 1,568 bytes each. Category 3 matches the 128-bit classical level the rest of the protocol targets. |
| **X-Wing (X25519 + ML-KEM-768)** | The IETF hybrid. Same trade-off as the hybrid above, and adds an X25519 key the protocol does not otherwise use. |
| **HQC** | Code-based, selected by NIST in 2025 as a non-lattice backup, not yet a final standard. Ciphertext is about 4.4 KB at the lowest level. Can be added later as a second `EncryptionScheme`. |
| **Classic McEliece** | Public keys of roughly 260 KB or more cannot reasonably live in portal storage. |
| **Decryption key in zone state** (the TIP-1094 FF1 model) | Removes the need for any proof, but puts the decryption key in every replica, including RPC-only followers, which today must not hold it. Re-encapsulation gives the same determinism without widening that boundary. |
| **Symmetric-only (TIP-1094 virtual addresses for everyone)** | Already quantum-safe, but needs a prior registration in the zone and carries no memo. It complements this TIP rather than replacing it. |

## Assumptions

| Assumption | If violated |
|---|---|
| ML-KEM-768 is IND-CCA2 secure. | Hidden recipients, memos and revealed senders become recoverable. There is no classical fallback. |
| Sequencers keep the ML-KEM seed `d || z` for the key's lifetime plus its grace period. | Deposits to that key bounce back. Funds return to `tempoRefundRecipient`; nothing is lost, but deposits fail. |
| Implementations perform the FIPS 203 encapsulation-key check and use the FIPS 203 internal (deterministic) encapsulation for re-encapsulation. | Implementations disagree on a deposit's outcome, which splits consensus. |
| Ciphertexts published before activation are already exposed to a future quantum adversary. | N/A: this TIP cannot protect them and does not try. |

---

# Specification

## Overview

### Terms

| Term | Meaning |
|---|---|
| Encapsulation key | An ML-KEM-768 public key `ek` (1,184 bytes) registered under a `keyIndex`. |
| KEM message | The 32-byte message `m` an ML-KEM encapsulation encrypts. With `ek`, it determines both the ML-KEM ciphertext and the shared secret. |
| Re-encapsulation check | Recomputing `ML-KEM-768.Encaps_internal(ek, m)` and comparing its ciphertext to the deposit's. |
| Legacy deposit | A `DepositType.Deposit` ECIES payload under today's rules. |

### Scope

In scope: encrypted deposits (`deposit`, `depositEncrypted`) and authenticated-withdrawal sender reveals (`revealTo` / `encryptedSender`).

Out of scope, because they need quantum resistance only once a quantum computer exists rather than now: sequencer settlement signatures, Commonware P2P keys, redacted-RPC authorization signatures, and Tempo account signatures (TIP-1107 owns that path). TIP-1094 virtual deposit addresses use FF1 with a symmetric key and are unaffected.

### Lifecycle

1. After activation, the admin or an active sequencer registers an ML-KEM-768 key.
2. Depositors build an ML-KEM payload against that `keyIndex`.
3. The sequencer decapsulates offchain and supplies, per deposit, the KEM message.
4. The native inbox re-encapsulates, derives the AES key from the shared secret and decrypts with AES-256-GCM.
5. Once the ML-KEM key is current, legacy keys expire after the existing grace period, and the portal stops accepting legacy deposits for them. The Chaum-Pedersen verifier stays only to replay historical blocks.

## Mechanics

### Key registration

`setSequencerEncryptionKeyV2(ek)` registers an ML-KEM-768 key with today's authorization (admin or active sequencer). The portal MUST:

1. Check `ek.length == 1184` and run the FIPS 203 encapsulation-key modulus check, reverting `InvalidEncapsulationKey()` on failure.
2. Append `EncryptionKeyEntry { scheme: MLKEM768, x: 0, yParity: 0, ekHash: keccak256(ek), activationBlock }` and store `ek` in a per-index byte array (37 slots).

A KEM has no non-interactive proof of possession, so registration proves only that an authorized caller chose `ek` (see [Open questions](#open-questions)). Rotation and `ENCRYPTION_KEY_GRACE_PERIOD` apply across schemes unchanged: registering an ML-KEM key starts the grace period of the previous legacy key.

### Deposit payload

An ML-KEM deposit appends `MlKemDeposit = 3` to `DepositType` (after TIP-1094's `ZoneVirtual = 2`) and carries 1,180 bytes:

```solidity
struct MlKemDepositPayload {
    bytes   kemCiphertext;   // exactly 1088 bytes, ML-KEM-768
    bytes12 nonce;
    bytes   ciphertext;      // exactly 64 bytes: to || memo || padding
    bytes16 tag;
}
```

The depositor:

1. Samples a fresh 32-byte `m` and computes `(kemCiphertext, ssKem) = ML-KEM-768.Encaps_internal(ek, m)`. It keeps `m` if it wants to be able to prove a wrongful rejection later.
2. Derives `aesKey = HKDF-SHA256(salt = "tempo-zone-mlkem-deposit-v1", ikm = ssKem, info = portal || uint256(keyIndex) || keccak256(kemCiphertext) || ekHash || sender)`. FIPS 203's shared secret does not depend on the ciphertext, so binding it here ties the AES key to this exact payload.
3. Encrypts `to || memo || padding` with AES-256-GCM.

The portal applies today's shape checks plus `kemCiphertext.length == 1088` (`InvalidKemCiphertextLength`), rejects a `keyIndex` whose scheme is not `MLKEM768` (`EncryptionSchemeMismatch`), and hashes the entry into the queue as `keccak256(abi.encode(DepositType.MlKemDeposit, deposit, prevHash))`.

### Zone-side verification

Each ML-KEM deposit consumes exactly one `MlKemDecryptionData`:

```solidity
struct MlKemDecryptionData {
    bytes32 kemMessage;   // m recovered by decapsulation, or zero
    bool    kemInvalid;   // decapsulation hit implicit rejection
}
```

The native inbox, with `ek` read from Tempo state for the deposit's `keyIndex` (never from the sequencer):

1. If `kemInvalid` is set, bounces the deposit.
2. Otherwise computes `(c', ssKem) = ML-KEM-768.Encaps_internal(ek, kemMessage)` and requires `c' == kemCiphertext`.
3. Derives `aesKey` as above and decrypts with AES-256-GCM.
4. Mints to the decrypted `to` through the existing path.

`kemInvalid`, a re-encapsulation mismatch, a GCM tag failure or a bad plaintext length takes today's bounce-back to `tempoRefundRecipient`. The sequencer gains no power it lacks today: it can force a refund, but it cannot redirect a deposit, because `ssKem` is fixed by `ek` and `kemMessage`, and only the true `m` reproduces the ciphertext. This check gives the key binding and attribution the Chaum-Pedersen proof gives today.

`kemInvalid` exists because ML-KEM's implicit rejection returns a pseudorandom key for a malformed ciphertext, which the zone cannot check. A depositor whose deposit was rejected with `kemInvalid` can publish `m`; anyone can then run the re-encapsulation check and show the sequencer rejected a valid ciphertext.

Revealing `m` in zone execution data discloses what `sharedSecret` discloses today: anyone who sees it can decrypt that one deposit. It stays inside the redacted zone data that `DecryptionData` occupies now.

### Authenticated withdrawals

`revealTo` additionally accepts a 1,184-byte ML-KEM-768 encapsulation key; the zone runs the FIPS 203 modulus check and reverts `InvalidRevealTo` otherwise. For an ML-KEM `revealTo`, `encryptedSender` is `kemCiphertext (1088) || nonce (12) || ciphertext (52) || tag (16)`, 1,168 bytes, with the AES key derived as for deposits under salt `"tempo-zone-mlkem-withdrawal-v1"`.

Sender reveals must stay byte-for-byte deterministic. The sequencer derives `m` and the nonce from a withdrawal derivation key and the existing context (zone ID, `revealTo`, `sender`, `txHash`, `fallbackNonce`). The derivation key comes from the ML-KEM seed, since the secp256k1 private key is recoverable by a quantum adversary:

```
withdrawalHmacKeyV2 = HMAC-SHA256(mlkemSeed (d || z, 64 bytes),
                                  "tempo-zone-authenticated-withdrawal-derivation-key-v2")
```

The same rule applies to any other secret the sequencer derives for encryption.

### Execution budget

The re-encapsulation check costs a fixed `MLKEM_DECAPS_VERIFY_GAS`, set from benchmarks of the reference implementation before this TIP leaves Draft, plus today's AES-GCM cost; it replaces the Chaum-Pedersen cost. An `MlKemDeposit` counts as one deposit in TIP-1171's per-block limit, and a full bucket of worst-case ML-KEM deposits MUST fit the zone system-transaction budget.

On Tempo, an ML-KEM deposit adds about 1,055 bytes of calldata over a legacy deposit, and an ML-KEM sender reveal adds about 1,055 bytes to each withdrawal that carries one.

## Interfaces

```solidity
enum EncryptionScheme { SECP256K1_ECIES, MLKEM768 }

struct EncryptionKeyEntry {
    EncryptionScheme scheme;
    bytes32 x;               // zero for MLKEM768
    uint8   yParity;         // zero for MLKEM768
    bytes32 ekHash;          // zero for SECP256K1_ECIES
    uint64  activationBlock;
}

interface IZonePortal {
    /// @notice Registers an ML-KEM-768 encryption key.
    /// @param ek ML-KEM-768 encapsulation key, exactly 1184 bytes, passing the FIPS 203 modulus check.
    /// @dev Reverts InvalidEncapsulationKey, Unauthorized.
    function setSequencerEncryptionKeyV2(bytes calldata ek) external;

    /// @notice Returns the ML-KEM encapsulation key registered at keyIndex.
    function encapsulationKeyAt(uint256 keyIndex) external view returns (bytes memory ek);

    function depositMlKem(
        address token, uint128 amount, uint256 keyIndex,
        MlKemDepositPayload calldata encrypted, address tempoRefundRecipient, uint128 maxFee
    ) external returns (bytes32 newCurrentDepositQueueHash);

    error InvalidEncapsulationKey();
    error InvalidKemCiphertextLength(uint256 actual, uint256 expected);
    error EncryptionSchemeMismatch(uint256 keyIndex);
}
```

`advanceTempo` takes `MlKemDecryptionData[]` alongside today's `DecryptionData[]`, each consumed in queue order by entries of its type; a missing or extra entry reverts the system transaction, as today.

# Compatibility

| Integration | What changes |
|---|---|
| Depositors and SDKs | Must build ML-KEM payloads once the zone's current key is ML-KEM; legacy payloads stop being accepted when the legacy key's grace period ends. Payloads grow by about 1 KB. |
| Zone deposit address worker (`zone-deposit-addresses`) | Its ECIES encryption moves to ML-KEM. |
| Sequencer operators | Generate and back up an ML-KEM seed, register with `setSequencerEncryptionKeyV2`, and provision it to every block-producing sequencer. The secp256k1 encryption key is needed only until its grace period ends. |
| Payload builder and prover | Produce and verify `MlKemDecryptionData`; the witness format gains the new type. |
| `revealTo` holders | Can opt into ML-KEM keys; 33-byte keys keep working, unprotected. |
| Historical blocks | Legacy deposits keep decoding under today's rules, including Chaum-Pedersen, forever. |

The reference implementation SHOULD use a formally verified ML-KEM (for example libcrux-ml-kem), and conformance tests MUST include the FIPS 203 known-answer vectors and cross-implementation vectors for the full deposit and reveal payloads.

# Observability

`EncryptionKeyUpdated` gains `scheme` and `ekHash`. `DepositFailed` gains a `reason` that distinguishes `KemInvalid` from other verification failures, so operators can alert on sequencer-declared rejections and depositors can tell when publishing `m` would show a wrongful rejection.

# Threat Model

**Harvest now, decrypt later.** A passive adversary records every Tempo ciphertext and later runs Shor. Against ML-KEM payloads it learns nothing. Legacy payloads, including any accepted during the grace period, remain exposed.

| Actor | Controls | Enforcing check | If it misbehaves |
|---|---|---|---|
| Sequencer | `MlKemDecryptionData` | Re-encapsulation against `ek` from Tempo state, GCM tag | Can force a refund (as today), cannot redirect. A false `kemInvalid` is publicly provable by the depositor. |
| Key registrant | `ek` | Authorization, modulus check | Can register an `ek` nobody can decapsulate; deposits to it bounce back until rotation. |
| Depositor | Payload | Portal shape checks, zone verification | Garbage ciphertext bounces to its own refund recipient. |
| Quantum adversary | Recovers secp256k1 secrets | ML-KEM, seed-derived derivation keys | Learns nothing from ML-KEM payloads; can forge sequencer signatures (out of scope). |

Residual risks: ciphertexts published before activation; a cryptanalytic break of ML-KEM, with no classical fallback; side channels in the sequencer's decapsulation.

# Invariants

- An ML-KEM deposit mints to `to` only if `Encaps_internal(ek[keyIndex], kemMessage)` reproduces `kemCiphertext` and the GCM tag verifies.
- No `MlKemDecryptionData` the sequencer can supply makes a valid ML-KEM deposit mint to any address other than its encrypted `to`.
- Every ML-KEM deposit ends in exactly one mint or exactly one bounce-back.
- The `ek` used in verification always comes from Tempo state at the deposit's `keyIndex`.
- Every implementation reaches the same outcome for every payload, including malformed ML-KEM ciphertexts and keys failing the modulus check.
- Sender reveals are byte-for-byte reproducible, and no encryption secret is derivable from a secp256k1 private key.

Tests MUST cover FIPS 203 vectors, a wrong `m`, `kemInvalid` on a valid ciphertext, cross-scheme `keyIndex` mismatch, rotation from legacy to ML-KEM across the grace period, and a property test that random `MlKemDecryptionData` never mints to an address other than the encrypted one.

# Open questions

1. **Proof of possession for `ek`.** Options: accept that registration proves only authorization (an unusable key causes bounces, not loss); or activate an ML-KEM key only after a threshold of sequencers attests that each decapsulated a self-test ciphertext.
2. **Legacy cutoff.** Rely on the existing grace period, or add an admin switch that rejects legacy payloads immediately once an ML-KEM key is current.

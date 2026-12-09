//! TIP-1196 symmetric encrypted deposits.
//!
//! A deposit code hides `salt (12) || recipient (20) || memo (32)` as two 32-byte AES-256-CBC
//! ciphertext words `c0 || c1` (zero IV, no padding) under the sequencer's key `K_v`, and commits to
//! the recipient and memo with
//!
//! ```text
//! blind = HMAC-SHA256(B_v, c0 || c1)
//! tag   = keccak256("tempo.zone.deposit.v1" || uint64(tempoChainId) || uint32(zoneId)
//!                   || blind || recipient || memo)
//! ```
//!
//! The inbox only recomputes `tag` from the sequencer's opening. Issuing and opening codes run in
//! the sequencer's key service.

use aes::{
    Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use alloy_primitives::{Address, B256, keccak256};
use tempo_contracts::zones::{SymmetricOpening, SymmetricPayload};

use crate::ecies::hmac_sha256;

/// Domain separator prefixed to every TIP-1196 commitment preimage.
pub const TAG_DOMAIN: &[u8; 21] = b"tempo.zone.deposit.v1";

/// Length of the packed commitment preimage.
pub const TAG_PREIMAGE_LEN: usize = 21 + 8 + 4 + 32 + 20 + 32;

/// Length of the random plaintext salt.
pub const SALT_LEN: usize = 12;

const BLOCK_LEN: usize = 16;
const PLAINTEXT_LEN: usize = 64;

/// One version of the sequencer's TIP-1196 deposit keys.
#[derive(Clone, PartialEq, Eq)]
pub struct SymmetricDepositKey {
    /// Sequencer-local key version, reported in openings and issued codes.
    pub version: u32,
    /// AES-256 key `K_v`.
    pub aes_key: [u8; 32],
    /// HMAC-SHA256 blinding key `B_v`.
    pub blind_key: [u8; 32],
}

impl core::fmt::Debug for SymmetricDepositKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SymmetricDepositKey")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// A freshly issued deposit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedDepositCode {
    /// First ciphertext word.
    pub c0: B256,
    /// Second ciphertext word.
    pub c1: B256,
    /// Commitment to the recipient and memo.
    pub tag: B256,
    /// Blind for the commitment; lets the holder check `tag` and must not be published.
    pub blind: B256,
}

/// Packs the commitment preimage for `tag`.
pub fn tag_preimage(
    tempo_chain_id: u64,
    zone_id: u32,
    blind: B256,
    recipient: Address,
    memo: B256,
) -> [u8; TAG_PREIMAGE_LEN] {
    let mut preimage = [0u8; TAG_PREIMAGE_LEN];
    let parts: [&[u8]; 6] = [
        TAG_DOMAIN,
        &tempo_chain_id.to_be_bytes(),
        &zone_id.to_be_bytes(),
        blind.as_slice(),
        recipient.as_slice(),
        memo.as_slice(),
    ];
    let mut offset = 0;
    for part in parts {
        preimage[offset..offset + part.len()].copy_from_slice(part);
        offset += part.len();
    }
    preimage
}

/// Computes the TIP-1196 commitment `tag`.
pub fn tag(tempo_chain_id: u64, zone_id: u32, blind: B256, recipient: Address, memo: B256) -> B256 {
    keccak256(tag_preimage(
        tempo_chain_id,
        zone_id,
        blind,
        recipient,
        memo,
    ))
}

/// Computes `blind = HMAC-SHA256(B_v, c0 || c1)`.
pub fn blind(blind_key: &[u8; 32], c0: B256, c1: B256) -> B256 {
    B256::from(hmac_sha256(blind_key, &join(c0, c1)))
}

/// Derives the plaintext salt `keccak256(r || callerEntropy)[0:12]`.
pub fn salt(random: &[u8; 32], caller_entropy: B256) -> [u8; SALT_LEN] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(random);
    input[32..].copy_from_slice(caller_entropy.as_slice());
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&keccak256(input)[..SALT_LEN]);
    salt
}

/// Issues a deposit code for `recipient` and `memo` under `key`.
///
/// `random` must be 32 fresh random bytes drawn inside the key service.
pub fn issue(
    key: &SymmetricDepositKey,
    tempo_chain_id: u64,
    zone_id: u32,
    recipient: Address,
    memo: B256,
    random: &[u8; 32],
    caller_entropy: B256,
) -> IssuedDepositCode {
    let mut plaintext = [0u8; PLAINTEXT_LEN];
    plaintext[..SALT_LEN].copy_from_slice(&salt(random, caller_entropy));
    plaintext[SALT_LEN..32].copy_from_slice(recipient.as_slice());
    plaintext[32..].copy_from_slice(memo.as_slice());

    let ciphertext = cbc_encrypt(&key.aes_key, plaintext);
    let c0 = B256::from_slice(&ciphertext[..32]);
    let c1 = B256::from_slice(&ciphertext[32..]);
    let blind = blind(&key.blind_key, c0, c1);
    IssuedDepositCode {
        c0,
        c1,
        tag: tag(tempo_chain_id, zone_id, blind, recipient, memo),
        blind,
    }
}

/// Opens `payload` with the first key in `keys` (newest first) whose recomputed `tag` matches, or
/// returns an unopened (all-zero) opening when none does.
pub fn open(
    keys: &[SymmetricDepositKey],
    tempo_chain_id: u64,
    zone_id: u32,
    payload: &SymmetricPayload,
) -> SymmetricOpening {
    let ciphertext = join(payload.c0, payload.c1);
    keys.iter()
        .find_map(|key| {
            let plaintext = cbc_decrypt(&key.aes_key, ciphertext);
            let recipient = Address::from_slice(&plaintext[SALT_LEN..32]);
            let memo = B256::from_slice(&plaintext[32..]);
            let blind = blind(&key.blind_key, payload.c0, payload.c1);
            (tag(tempo_chain_id, zone_id, blind, recipient, memo) == payload.tag).then_some(
                SymmetricOpening {
                    opened: true,
                    keyVersion: key.version,
                    blind,
                    recipient,
                    memo,
                },
            )
        })
        .unwrap_or_default()
}

/// Whether an unopened `opening` has every other field zero, as the inbox requires.
pub fn is_canonical_unopened(opening: &SymmetricOpening) -> bool {
    !opening.opened
        && opening.keyVersion == 0
        && opening.blind.is_zero()
        && opening.recipient.is_zero()
        && opening.memo.is_zero()
}

fn join(c0: B256, c1: B256) -> [u8; PLAINTEXT_LEN] {
    let mut out = [0u8; PLAINTEXT_LEN];
    out[..32].copy_from_slice(c0.as_slice());
    out[32..].copy_from_slice(c1.as_slice());
    out
}

fn cbc_encrypt(key: &[u8; 32], mut data: [u8; PLAINTEXT_LEN]) -> [u8; PLAINTEXT_LEN] {
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut previous = [0u8; BLOCK_LEN];
    for chunk in data.chunks_exact_mut(BLOCK_LEN) {
        for (byte, prev) in chunk.iter_mut().zip(previous) {
            *byte ^= prev;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
        previous.copy_from_slice(chunk);
    }
    data
}

fn cbc_decrypt(key: &[u8; 32], mut data: [u8; PLAINTEXT_LEN]) -> [u8; PLAINTEXT_LEN] {
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut previous = [0u8; BLOCK_LEN];
    for chunk in data.chunks_exact_mut(BLOCK_LEN) {
        let mut current = [0u8; BLOCK_LEN];
        current.copy_from_slice(chunk);
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
        for (byte, prev) in chunk.iter_mut().zip(previous) {
            *byte ^= prev;
        }
        previous = current;
    }
    data
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{address, b256, hex};
    use test_case::test_case;

    use super::*;

    const CHAIN_ID: u64 = 4217;
    const ZONE_ID: u32 = 7;

    fn key(version: u32, seed: u8) -> SymmetricDepositKey {
        SymmetricDepositKey {
            version,
            aes_key: [seed; 32],
            blind_key: [seed.wrapping_add(1); 32],
        }
    }

    fn payload(code: IssuedDepositCode) -> SymmetricPayload {
        SymmetricPayload {
            c0: code.c0,
            c1: code.c1,
            tag: code.tag,
        }
    }

    /// NIST SP 800-38A F.2.5 (CBC-AES256), with the IV folded into the first plaintext block so
    /// the zero-IV construction reproduces it.
    #[test]
    fn cbc_matches_nist_vector() {
        let key = hex!("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = hex!("000102030405060708090a0b0c0d0e0f");
        let plaintext = hex!(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
        );
        let mut folded = plaintext;
        for (byte, iv) in folded[..BLOCK_LEN].iter_mut().zip(iv) {
            *byte ^= iv;
        }
        let ciphertext = cbc_encrypt(&key, folded);
        assert_eq!(
            ciphertext,
            hex!(
                "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
                "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
            )
        );
        assert_eq!(cbc_decrypt(&key, ciphertext), folded);
    }

    #[test]
    fn tag_preimage_layout() {
        let blind = B256::repeat_byte(0xbb);
        let recipient = address!("0x1111111111111111111111111111111111111111");
        let memo = B256::repeat_byte(0xcc);
        let preimage = tag_preimage(CHAIN_ID, ZONE_ID, blind, recipient, memo);
        assert_eq!(&preimage[..21], TAG_DOMAIN);
        assert_eq!(&preimage[21..29], &CHAIN_ID.to_be_bytes());
        assert_eq!(&preimage[29..33], &ZONE_ID.to_be_bytes());
        assert_eq!(&preimage[33..65], blind.as_slice());
        assert_eq!(&preimage[65..85], recipient.as_slice());
        assert_eq!(&preimage[85..], memo.as_slice());
    }

    /// Fixed conformance vector, cross-checked against pycryptodome: keys `K = 0x42..`, `B = 0x43..`, `r = 0x09..`, zero entropy.
    #[test]
    fn conformance_vector() {
        let recipient = address!("0x2222222222222222222222222222222222222222");
        let memo = b256!("0x00000000000000000000000000000000000000000000000000000000deadbeef");
        let code = issue(
            &key(3, 0x42),
            CHAIN_ID,
            ZONE_ID,
            recipient,
            memo,
            &[9; 32],
            B256::ZERO,
        );
        assert_eq!(
            code,
            IssuedDepositCode {
                c0: b256!("0xfb8b66762790f56a41958386ced24d38016784409383b6201e9c3ce0eda9c435"),
                c1: b256!("0xce051561b27e690c807a2f70e5add6071b08ca3994209e513567e3bfbca03beb"),
                tag: b256!("0xd7a8418e979e384c5f3c5386d54f4901c0733994a5a75330414342352a7254d6"),
                blind: b256!("0xed4ac85e0a1d6fdc36c27e31c6f15fa85cc068d6bfa12238e6735b1864f6f601"),
            }
        );
    }

    #[test_case(B256::ZERO ; "zero memo")]
    #[test_case(B256::repeat_byte(0xee) ; "nonzero memo")]
    fn issue_then_open_round_trips(memo: B256) {
        let key = key(3, 0x42);
        let recipient = address!("0x2222222222222222222222222222222222222222");
        let code = issue(
            &key,
            CHAIN_ID,
            ZONE_ID,
            recipient,
            memo,
            &[9; 32],
            B256::ZERO,
        );
        assert_eq!(
            code.tag,
            tag(CHAIN_ID, ZONE_ID, code.blind, recipient, memo)
        );
        assert_eq!(
            open(&[key], CHAIN_ID, ZONE_ID, &payload(code)),
            SymmetricOpening {
                opened: true,
                keyVersion: 3,
                blind: code.blind,
                recipient,
                memo,
            }
        );
    }

    #[test]
    fn open_tries_every_held_version() {
        let old = key(1, 0x01);
        let new = key(2, 0x02);
        let recipient = address!("0x3333333333333333333333333333333333333333");
        let code = issue(
            &old,
            CHAIN_ID,
            ZONE_ID,
            recipient,
            B256::ZERO,
            &[1; 32],
            B256::ZERO,
        );
        let opening = open(&[new, old], CHAIN_ID, ZONE_ID, &payload(code));
        assert!(opening.opened);
        assert_eq!(opening.keyVersion, 1);
    }

    #[test_case(CHAIN_ID + 1, ZONE_ID ; "wrong chain")]
    #[test_case(CHAIN_ID, ZONE_ID + 1 ; "wrong zone")]
    fn open_rejects_other_domains(chain_id: u64, zone_id: u32) {
        let key = key(1, 0x05);
        let recipient = address!("0x4444444444444444444444444444444444444444");
        let code = issue(
            &key,
            CHAIN_ID,
            ZONE_ID,
            recipient,
            B256::ZERO,
            &[2; 32],
            B256::ZERO,
        );
        assert!(is_canonical_unopened(&open(
            &[key],
            chain_id,
            zone_id,
            &payload(code)
        )));
    }

    #[test]
    fn open_without_matching_key_is_unopened() {
        let recipient = address!("0x5555555555555555555555555555555555555555");
        let code = issue(
            &key(1, 0x06),
            CHAIN_ID,
            ZONE_ID,
            recipient,
            B256::ZERO,
            &[3; 32],
            B256::ZERO,
        );
        assert!(is_canonical_unopened(&open(
            &[key(2, 0x07)],
            CHAIN_ID,
            ZONE_ID,
            &payload(code)
        )));
    }

    #[test]
    fn caller_entropy_changes_salt() {
        let random = [4; 32];
        assert_ne!(
            salt(&random, B256::ZERO),
            salt(&random, B256::repeat_byte(1))
        );
    }

    #[test_case(SymmetricOpening::default(), true ; "all zero")]
    #[test_case(SymmetricOpening { keyVersion: 1, ..Default::default() }, false ; "key version set")]
    #[test_case(SymmetricOpening { blind: B256::repeat_byte(1), ..Default::default() }, false ; "blind set")]
    #[test_case(SymmetricOpening { recipient: Address::repeat_byte(1), ..Default::default() }, false ; "recipient set")]
    #[test_case(SymmetricOpening { memo: B256::repeat_byte(1), ..Default::default() }, false ; "memo set")]
    #[test_case(SymmetricOpening { opened: true, ..Default::default() }, false ; "opened")]
    fn canonical_unopened(opening: SymmetricOpening, expected: bool) {
        assert_eq!(is_canonical_unopened(&opening), expected);
    }
}

//! Interop with @noble/post-quantum 0.4.1 (the SLH-DSA library viem and ox sign with): pure-mode
//! SLH-DSA-SHAKE-128s signatures (empty context) over TIP-1190 role digests, and the key's
//! TIP-1190 address `last20(keccak256(0x06 || DOMAIN_TAG[0x06] || pk))`, derived with
//! @noble/hashes' keccak_256.
//!
//! The fixture is `<public key> <address>`, then one `<digest> <signature>` line per role digest:
//! 32 `0xa5` bytes as a `recover` hash, and its configurable account owner-approval digest for
//! account `0x11..11` at version 7.

use alloy_primitives::{Address, B256, hex};
use tempo_primitives::{
    crypto::{derive_slh_dsa_128s_address, verify_slh_dsa_128s},
    transaction::configurable_account_digest,
};

struct Fixture {
    public_key: B256,
    address: Address,
    signatures: Vec<(B256, Vec<u8>)>,
}

fn fixture() -> Fixture {
    let mut lines = include_str!("fixtures/noble_slh_dsa_shake_128s.txt").lines();
    let mut key = lines.next().unwrap().split(' ');
    let public_key = key.next().unwrap().parse().unwrap();
    let address = key.next().unwrap().parse().unwrap();
    let signatures = lines
        .map(|line| {
            let (digest, signature) = line.split_once(' ').unwrap();
            (digest.parse().unwrap(), hex::decode(signature).unwrap())
        })
        .collect();
    Fixture {
        public_key,
        address,
        signatures,
    }
}

fn digests() -> [B256; 2] {
    let hash = B256::repeat_byte(0xa5);
    [
        hash,
        configurable_account_digest(hash, Address::repeat_byte(0x11), 7),
    ]
}

#[test]
fn derives_noble_address() {
    let fixture = fixture();
    assert_eq!(
        derive_slh_dsa_128s_address(&fixture.public_key),
        fixture.address
    );
}

#[test]
fn verifies_noble_signatures() {
    let fixture = fixture();
    let digests = digests();
    assert_eq!(fixture.signatures.len(), digests.len());
    for ((digest, signature), expected) in fixture.signatures.iter().zip(&digests) {
        assert_eq!(digest, expected);
        assert!(verify_slh_dsa_128s(&fixture.public_key, signature, digest));
    }
}

#[test]
fn rejects_tampered_or_cross_digest_noble_signatures() {
    let fixture = fixture();
    let digests = digests();
    let (_, signature) = &fixture.signatures[0];
    // A signature over one role digest does not verify over another.
    assert!(!verify_slh_dsa_128s(
        &fixture.public_key,
        signature,
        &digests[1]
    ));
    let mut tampered = signature.clone();
    tampered[signature.len() / 2] ^= 0x01;
    assert!(!verify_slh_dsa_128s(
        &fixture.public_key,
        &tampered,
        &digests[0]
    ));
}

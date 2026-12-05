//! Interop with @noble/post-quantum 0.4.1 (the SLH-DSA library viem and ox sign with):
//! HashSLH-DSA-SHAKE-128s signatures with a SHAKE-256 prehash over TIP-1190 role payloads, and the
//! key's TIP-1190 address, which noble derived with its own SHAKE256.
//!
//! The fixture is `<public key> <address>`, then one `<context> <signature>` line per role, signed
//! over a hash of 32 `0xa5` bytes, and for the configurable account role, account `0x11..11` at
//! version 7.

use alloy_primitives::{Address, B256, hex};
use tempo_primitives::crypto::{
    SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT, SLH_DSA_MESSAGE_CONTEXT, SlhDsaPayload,
    derive_slh_dsa_128s_address, verify_slh_dsa_128s,
};

struct Fixture {
    public_key: B256,
    address: Address,
    signatures: Vec<(String, Vec<u8>)>,
}

fn fixture() -> Fixture {
    let mut lines = include_str!("fixtures/noble_slh_dsa_shake_128s.txt").lines();
    let mut key = lines.next().unwrap().split(' ');
    let public_key = key.next().unwrap().parse().unwrap();
    let address = key.next().unwrap().parse().unwrap();
    let signatures = lines
        .map(|line| {
            let (context, signature) = line.split_once(' ').unwrap();
            (context.to_owned(), hex::decode(signature).unwrap())
        })
        .collect();
    Fixture {
        public_key,
        address,
        signatures,
    }
}

fn payloads() -> [SlhDsaPayload; 2] {
    let hash = B256::repeat_byte(0xa5);
    [
        SlhDsaPayload::message(hash),
        SlhDsaPayload::configurable_message(hash, Address::repeat_byte(0x11), 7),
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
    let payloads = payloads();
    assert_eq!(fixture.signatures.len(), payloads.len());
    for ((context, signature), payload) in fixture.signatures.iter().zip(&payloads) {
        assert_eq!(context.as_bytes(), payload.context);
        assert!(verify_slh_dsa_128s(&fixture.public_key, signature, payload));
    }
    assert_eq!(payloads[0].context, SLH_DSA_MESSAGE_CONTEXT);
    assert_eq!(payloads[1].context, SLH_DSA_CONFIGURABLE_MESSAGE_CONTEXT);
}

#[test]
fn rejects_tampered_or_cross_role_noble_signatures() {
    let fixture = fixture();
    let payloads = payloads();
    let (_, signature) = &fixture.signatures[0];
    // A signature for one role does not verify under another.
    assert!(!verify_slh_dsa_128s(
        &fixture.public_key,
        signature,
        &payloads[1]
    ));
    let mut tampered = signature.clone();
    tampered[signature.len() / 2] ^= 0x01;
    assert!(!verify_slh_dsa_128s(
        &fixture.public_key,
        &tampered,
        &payloads[0]
    ));
}

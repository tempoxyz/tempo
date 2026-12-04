//! Interop with viem (wevm/viem#5733 on wevm/ox#755, signing with @noble/post-quantum): a
//! configurable account transaction that viem signed with a secp256k1 owner and an
//! SLH-DSA-SHA2-128s owner under TIP-1190's configurable account transaction role.
//!
//! The fixture is `<account> <raw transaction>` for a 2-of-2 of the two owners.

use alloy_consensus::transaction::SignerRecoverable;
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, hex};
use tempo_primitives::{TempoTxEnvelope, transaction::TempoSignature};

fn fixture() -> (Address, Vec<u8>) {
    let mut parts = include_str!("fixtures/viem_slh_dsa_tx.txt")
        .trim()
        .split(' ');
    let account = parts.next().unwrap().parse().unwrap();
    let raw = hex::decode(parts.next().unwrap()).unwrap();
    (account, raw)
}

#[test]
fn recovers_viem_signed_slh_dsa_approval() {
    let (account, raw) = fixture();
    let tx = TempoTxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
    let TempoTxEnvelope::AA(signed) = &tx else {
        panic!("expected a Tempo transaction")
    };
    let TempoSignature::ConfigurableAccount(signature) = signed.signature() else {
        panic!("expected a configurable account signature")
    };
    assert!(signature.has_post_quantum_approval());
    assert_eq!(tx.recover_signer().unwrap(), account);
}

#[test]
fn rejects_tampered_viem_slh_dsa_approval() {
    let (_, mut raw) = fixture();
    // The SLH-DSA signature makes up most of the transaction, so this corrupts it.
    let middle = raw.len() / 2;
    raw[middle] ^= 0x01;
    let tx = TempoTxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
    assert!(tx.recover_signer().is_err());
}

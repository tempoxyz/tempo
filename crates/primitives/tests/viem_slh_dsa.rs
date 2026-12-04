//! Interop with viem (wevm/viem#5733 on wevm/ox#755): configurable account transactions that viem
//! signed with a secp256k1 owner and an SLH-DSA owner under TIP-1190's `configurableTx` role.
//!
//! Each fixture line is `<config format> <account> <raw transaction>`: a 2-of-2 of secp256k1 and
//! SLH-DSA-SHA2-128s (`configV0`), and of secp256k1 and SLH-DSA-SHAKE-256s (`configV1`).

use alloy_consensus::transaction::SignerRecoverable;
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, hex};
use tempo_primitives::{TempoTxEnvelope, transaction::TempoSignature};

fn fixtures() -> impl Iterator<Item = (u8, Address, Vec<u8>)> {
    include_str!("fixtures/viem_slh_dsa_txs.txt")
        .lines()
        .map(|line| {
            let mut parts = line.split(' ');
            let format = parts.next().unwrap().parse().unwrap();
            let account = parts.next().unwrap().parse().unwrap();
            let raw = hex::decode(parts.next().unwrap()).unwrap();
            (format, account, raw)
        })
}

#[test]
fn recovers_viem_signed_slh_dsa_approvals() {
    let mut formats = Vec::new();
    for (format, account, raw) in fixtures() {
        let tx = TempoTxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
        let TempoTxEnvelope::AA(signed) = &tx else {
            panic!("expected a Tempo transaction")
        };
        let TempoSignature::ConfigurableAccount(signature) = signed.signature() else {
            panic!("expected a configurable account signature")
        };
        assert_eq!(signature.config().is_v1(), format == 1);
        assert!(signature.has_slh_dsa_approval());
        assert_eq!(tx.recover_signer().unwrap(), account);
        formats.push(format);
    }
    assert_eq!(formats, [0, 1]);
}

#[test]
fn rejects_tampered_viem_slh_dsa_approvals() {
    for (_, _, mut raw) in fixtures() {
        // The SLH-DSA signature makes up most of the transaction, so this corrupts it.
        let middle = raw.len() / 2;
        raw[middle] ^= 0x01;
        let tx = TempoTxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
        assert!(tx.recover_signer().is_err());
    }
}

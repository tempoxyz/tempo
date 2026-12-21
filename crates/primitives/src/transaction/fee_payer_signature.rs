//! Fee payer signature of a sponsored `0x76` transaction.

use super::tt_signature::PrimitiveSignature;
use alloy_primitives::Signature;
use alloy_rlp::{BufMut, Decodable, Encodable, Header};
use tempo_hardfork::TempoHardfork;

/// Signature of the fee payer sponsoring a `0x76` transaction: secp256k1 or, from T16, an
/// SLH-DSA-SHAKE-128s signature (TIP-1190).
///
/// RLP encodes a secp256k1 signature as the list `[y_parity, r, s]`, as before T16, and any other
/// type as the byte string of its type-prefixed encoding. Construction and decoding reject every
/// other type, so the inner signature is always one of these.
#[derive(Clone, Debug, PartialEq, Eq, Hash, derive_more::Deref)]
pub struct FeePayerSignature(PrimitiveSignature);

impl FeePayerSignature {
    /// Wraps a secp256k1 fee payer signature.
    pub const fn secp256k1(signature: Signature) -> Self {
        Self(PrimitiveSignature::Secp256k1(signature))
    }

    /// The secp256k1 signature, or `None` for a post-quantum signature.
    pub const fn as_secp256k1(&self) -> Option<&Signature> {
        match &self.0 {
            PrimitiveSignature::Secp256k1(signature) => Some(signature),
            _ => None,
        }
    }

    /// Whether this fee payer signature type is valid at `spec`: SLH-DSA fee payers activate at T16.
    pub fn is_active_at(&self, spec: TempoHardfork) -> bool {
        self.as_secp256k1().is_some() || spec.is_t16()
    }

    /// Gas the fee payer signature adds to intrinsic gas: none for secp256k1, whose verification
    /// has always been free, and the full [`PrimitiveSignature::verification_gas`] otherwise.
    pub fn intrinsic_verification_gas(&self) -> u64 {
        if self.as_secp256k1().is_some() {
            0
        } else {
            self.0.verification_gas()
        }
    }
}

impl From<Signature> for FeePayerSignature {
    fn from(signature: Signature) -> Self {
        Self::secp256k1(signature)
    }
}

impl TryFrom<PrimitiveSignature> for FeePayerSignature {
    type Error = &'static str;

    /// Fails for a signature type that cannot sign as fee payer (P256 or WebAuthn).
    fn try_from(signature: PrimitiveSignature) -> Result<Self, Self::Error> {
        match signature {
            PrimitiveSignature::Secp256k1(_) | PrimitiveSignature::SlhDsa128s(_) => {
                Ok(Self(signature))
            }
            _ => Err("signature type cannot sign as fee payer"),
        }
    }
}

impl From<FeePayerSignature> for PrimitiveSignature {
    fn from(signature: FeePayerSignature) -> Self {
        signature.0
    }
}

impl Encodable for FeePayerSignature {
    fn encode(&self, out: &mut dyn BufMut) {
        match &self.0 {
            PrimitiveSignature::Secp256k1(signature) => {
                Header {
                    list: true,
                    payload_length: signature.rlp_rs_len() + signature.v().length(),
                }
                .encode(out);
                signature.write_rlp_vrs(out, signature.v());
            }
            signature => signature.encode(out),
        }
    }

    fn length(&self) -> usize {
        match &self.0 {
            PrimitiveSignature::Secp256k1(signature) => Header {
                list: true,
                payload_length: signature.rlp_rs_len() + signature.v().length(),
            }
            .length_with_payload(),
            signature => signature.length(),
        }
    }
}

impl Decodable for FeePayerSignature {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        if buf
            .first()
            .is_some_and(|first| *first >= alloy_rlp::EMPTY_LIST_CODE)
        {
            let mut payload = Header::decode_bytes(buf, true)?;
            let signature = Signature::decode_rlp_vrs(&mut payload, bool::decode)?;
            if !payload.is_empty() {
                return Err(alloy_rlp::Error::UnexpectedLength);
            }
            return Ok(signature.into());
        }
        match PrimitiveSignature::decode(buf)? {
            // A secp256k1 fee payer signature has exactly one encoding: the list.
            PrimitiveSignature::Secp256k1(_) => Err(alloy_rlp::Error::UnexpectedString),
            signature => Self::try_from(signature).map_err(alloy_rlp::Error::Custom),
        }
    }
}

#[cfg(feature = "reth-codec")]
impl reth_codecs::Compact for FeePayerSignature {
    /// Writes a secp256k1 signature with `Signature`'s layout and returns its parity (`0` or `1`), so
    /// fee payer signatures stored before T16 still decode. Any other type writes its type-prefixed
    /// encoding and returns its length, which is always above 1.
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: alloy_rlp::BufMut + AsMut<[u8]>,
    {
        match &self.0 {
            PrimitiveSignature::Secp256k1(signature) => signature.to_compact(buf),
            signature => {
                let bytes = signature.to_bytes();
                buf.put_slice(&bytes);
                bytes.len()
            }
        }
    }

    fn from_compact(buf: &[u8], identifier: usize) -> (Self, &[u8]) {
        if identifier <= 1 {
            let (signature, buf) = Signature::from_compact(buf, identifier);
            return (signature.into(), buf);
        }
        let (bytes, buf) = buf.split_at(identifier);
        let signature = PrimitiveSignature::from_bytes(bytes)
            .and_then(Self::try_from)
            .expect("stored fee payer signatures were validated when decoded");
        (signature, buf)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for FeePayerSignature {
    /// Serializes a secp256k1 signature as a plain `Signature`, as before T16, and any other type
    /// as its tagged [`PrimitiveSignature`].
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            PrimitiveSignature::Secp256k1(signature) => signature.serialize(serializer),
            signature => signature.serialize(serializer),
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for FeePayerSignature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Tagged(PrimitiveSignature),
            Secp256k1(Signature),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Tagged(signature) => Self::try_from(signature).map_err(serde::de::Error::custom),
            Repr::Secp256k1(signature) => Ok(signature.into()),
        }
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for FeePayerSignature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match Self::try_from(PrimitiveSignature::arbitrary(u)?) {
            Ok(signature) => Ok(signature),
            Err(_) => Ok(Signature::arbitrary(u)?.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        gas::SLH_DSA_128S_VERIFY_GAS,
        transaction::{
            SLH_DSA_128S_SIGNATURE_ENCODED_LENGTH, SlhDsa128sSignature,
            tt_signature::P256SignatureWithPreHash,
        },
    };
    use alloy_primitives::{B256, FixedBytes, U256};

    fn slh_dsa() -> FeePayerSignature {
        FeePayerSignature::try_from(PrimitiveSignature::SlhDsa128s(Box::new(
            SlhDsa128sSignature {
                public_key: B256::repeat_byte(0x11),
                signature: FixedBytes::repeat_byte(0x22),
            },
        )))
        .unwrap()
    }

    #[test]
    fn transaction_size_counts_slh_dsa_fee_payer_bytes() {
        use crate::transaction::TempoTransaction;

        let unsponsored = TempoTransaction::default();
        let secp = TempoTransaction {
            fee_payer_signature: Some(Signature::test_signature().into()),
            ..Default::default()
        };
        let slh_dsa = TempoTransaction {
            fee_payer_signature: Some(slh_dsa()),
            ..Default::default()
        };
        assert_eq!(secp.size(), unsponsored.size());
        assert_eq!(
            slh_dsa.size(),
            unsponsored.size() + size_of::<SlhDsa128sSignature>()
        );
    }

    #[test]
    fn rlp_round_trips_both_types() {
        for signature in [Signature::test_signature().into(), slh_dsa()] {
            let encoded = alloy_rlp::encode(&signature);
            assert_eq!(encoded.len(), signature.length());
            assert_eq!(
                alloy_rlp::decode_exact::<FeePayerSignature>(&encoded).unwrap(),
                signature
            );
        }
    }

    #[test]
    fn secp256k1_keeps_its_list_encoding() {
        let signature = Signature::test_signature();
        let mut legacy = Vec::new();
        Header {
            list: true,
            payload_length: signature.rlp_rs_len() + signature.v().length(),
        }
        .encode(&mut legacy);
        signature.write_rlp_vrs(&mut legacy, signature.v());
        assert_eq!(
            alloy_rlp::encode(FeePayerSignature::from(signature)),
            legacy
        );
    }

    #[test]
    fn decode_rejects_secp256k1_bytes_and_p256() {
        let secp256k1 =
            alloy_rlp::encode(PrimitiveSignature::Secp256k1(Signature::test_signature()));
        assert_eq!(
            alloy_rlp::decode_exact::<FeePayerSignature>(&secp256k1),
            Err(alloy_rlp::Error::UnexpectedString)
        );
        let p256 = alloy_rlp::encode(PrimitiveSignature::P256(P256SignatureWithPreHash {
            r: B256::ZERO,
            s: B256::ZERO,
            pub_key_x: B256::ZERO,
            pub_key_y: B256::ZERO,
            pre_hash: false,
        }));
        assert_eq!(
            alloy_rlp::decode_exact::<FeePayerSignature>(&p256),
            Err(alloy_rlp::Error::Custom(
                "signature type cannot sign as fee payer"
            ))
        );
    }

    #[test]
    fn intrinsic_gas_charges_only_post_quantum() {
        assert_eq!(
            FeePayerSignature::from(Signature::test_signature()).intrinsic_verification_gas(),
            0
        );
        assert_eq!(
            slh_dsa().intrinsic_verification_gas(),
            SLH_DSA_128S_VERIFY_GAS + 16 * SLH_DSA_128S_SIGNATURE_ENCODED_LENGTH as u64
        );
    }

    #[cfg(feature = "reth-codec")]
    #[test]
    fn compact_keeps_secp256k1_layout() {
        use reth_codecs::Compact;

        let signature = Signature::new(U256::from(1), U256::from(2), true);
        let mut legacy = Vec::new();
        let legacy_identifier = Some(signature).to_compact(&mut legacy);
        let mut current = Vec::new();
        let identifier = Some(FeePayerSignature::from(signature)).to_compact(&mut current);
        assert_eq!((identifier, &current), (legacy_identifier, &legacy));

        for signature in [signature.into(), slh_dsa()] {
            let mut buf = Vec::new();
            let identifier = Some(signature.clone()).to_compact(&mut buf);
            assert_eq!(
                Option::<FeePayerSignature>::from_compact(&buf, identifier).0,
                Some(signature)
            );
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_keeps_secp256k1_shape() {
        let signature = Signature::test_signature();
        assert_eq!(
            serde_json::to_value(FeePayerSignature::from(signature)).unwrap(),
            serde_json::to_value(signature).unwrap()
        );
        for signature in [signature.into(), slh_dsa()] {
            let json = serde_json::to_string(&signature).unwrap();
            assert_eq!(
                serde_json::from_str::<FeePayerSignature>(&json).unwrap(),
                signature
            );
        }
    }
}

use alloy_primitives::{Address, B256, Bytes};
use alloy_rlp::decode_exact;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use tempo_primitives::transaction::AccountConfig;

/// One independently signed configurable role in a simulation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigurableAccountSimulationSpec {
    /// Signing account. For a grant: the parent (the default) or an admin. For the outer
    /// signature: the role account (the sender, or the `keyId` delegate), checked when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Address>,
    /// Full configuration at the requested state, encoded as RLP bytes.
    #[serde(with = "serde_configurable_account_config")]
    pub config: AccountConfig,
    /// Primitive owners in signing order.
    pub approvals: Vec<ConfigurableAccountSimulationApproval>,
}

/// Primitive signature cost to model for one configured owner.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigurableAccountSimulationApproval {
    /// Configured owner whose approval is modeled: its 32-byte owner ID. A 20-byte address is
    /// accepted for a classical owner and stands for `0x00 * 12 || address`.
    #[serde(with = "serde_owner_id")]
    pub owner: B256,
    /// Omission conservatively models a maximum-size `WebAuthn` approval, an upper bound for every
    /// type but SLH-DSA: an SLH-DSA owner must pass `slhDsa128` or `slhDsa256`, or the estimate
    /// comes out low.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<PrimitiveSignatureType>,
    /// `WebAuthn` data-length hint; see [`TempoTransactionRequest::key_data`](super::TempoTransactionRequest::key_data).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_data: Option<Bytes>,
}

/// Signature type of a primitive owner key: every [`SignatureType`](tempo_primitives::SignatureType)
/// but a configurable account, which an owner approval cannot use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PrimitiveSignatureType {
    /// A secp256k1 signature.
    Secp256k1,
    /// A P256 signature.
    P256,
    /// A `WebAuthn` P256 assertion.
    WebAuthn,
    /// An SLH-DSA-SHA2-128s signature, modeled at its fixed 7,889 bytes with every byte nonzero, so
    /// the estimate is an upper bound on its calldata gas.
    #[serde(alias = "slhDsa", alias = "slhDsa128s")]
    SlhDsa128,
    /// An SLH-DSA-SHAKE-256s signature (`configV1` owners only), modeled at its fixed 29,857 bytes
    /// with every byte nonzero.
    #[serde(alias = "slhDsa256s")]
    SlhDsa256,
}

/// Serializes an owner ID as a 20-byte address when it embeds one, and accepts either form.
mod serde_owner_id {
    use super::*;
    pub(super) fn serialize<S: Serializer>(owner: &B256, serializer: S) -> Result<S::Ok, S::Error> {
        if owner[..12] == [0u8; 12] {
            Address::from_word(*owner).serialize(serializer)
        } else {
            owner.serialize(serializer)
        }
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<B256, D::Error> {
        let bytes = Bytes::deserialize(deserializer)?;
        match bytes.len() {
            20 => Ok(Address::from_slice(&bytes).into_word()),
            32 => Ok(B256::from_slice(&bytes)),
            _ => Err(D::Error::custom(
                "owner must be a 20-byte address or 32-byte owner ID",
            )),
        }
    }
}

mod serde_configurable_account_config {
    use super::*;
    pub(super) fn serialize<S: Serializer>(
        config: &AccountConfig,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Bytes::from(alloy_rlp::encode(config)).serialize(serializer)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<AccountConfig, D::Error> {
        decode_exact(&Bytes::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

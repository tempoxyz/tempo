//! Local ML-DSA-87 signing for Tempo post-quantum signatures (TIP-1193).

use std::fmt;

use alloy_consensus::SignableTransaction;
use alloy_network::{NetworkTransactionBuilder, NetworkWallet, TransactionBuilder};
use alloy_primitives::{Address, B256, Bytes, ChainId};
use alloy_signer::{Signer, SignerSync};
use ml_dsa::{B32, MlDsa87, SigningKey};
use tempo_primitives::{
    TempoTxEnvelope,
    crypto::SlhDsaPayload,
    transaction::{
        MlDsa87Signature, PrimitiveSignature, TempoSignature, TempoTypedTransaction,
        derive_ml_dsa_87_address,
    },
};

use crate::{TempoNetwork, rpc::TempoTransactionRequest};

/// A local ML-DSA-87 key producing hedged (randomized) pure-mode Tempo signatures.
///
/// Every signature signs a TIP-1190 role payload `X` as `ML-DSA.Sign(sk, SHA-512(X), ctx)`, with
/// fresh randomness per signature (FIPS 204 hedged signing):
/// - [`NetworkWallet`] signs a standalone sender's own transactions under `tempo:tx:v1`.
/// - [`Signer::sign_hash`] signs a digest under `tempo:message:v1`, the context
///   `ISignatureVerifier.recover` and `verify` check; it is not a transaction signature.
/// - [`Self::sign_payload`] signs any role, such as a configurable account owner approval
///   ([`SlhDsaPayload::configurable_tx`]).
#[derive(Clone)]
pub struct TempoMlDsa87Signer {
    signing_key: SigningKey<MlDsa87>,
    public_key: Bytes,
    address: Address,
    chain_id: Option<ChainId>,
}

impl fmt::Debug for TempoMlDsa87Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempoMlDsa87Signer")
            .field("address", &self.address)
            .field("chain_id", &self.chain_id)
            .finish_non_exhaustive()
    }
}

impl TempoMlDsa87Signer {
    /// The key derived from the 32-byte FIPS 204 seed `ξ` (`ML-DSA.KeyGen_internal`).
    pub fn from_seed(seed: &B256) -> Self {
        let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(seed.0));
        let public_key = Bytes::from(signing_key.expanded_key().verifying_key().encode().to_vec());
        Self {
            address: derive_ml_dsa_87_address(&public_key),
            signing_key,
            public_key,
            chain_id: None,
        }
    }

    /// A key from a fresh random seed.
    pub fn random() -> Self {
        Self::from_seed(&B256::random())
    }

    /// The 2,592-byte encoded public key.
    pub const fn public_key(&self) -> &Bytes {
        &self.public_key
    }

    /// The 32-byte seed the key derives from. This is the private key.
    pub fn seed(&self) -> B256 {
        B256::from_slice(self.signing_key.as_seed())
    }

    /// Signs the role payload `payload`: hedged pure-mode ML-DSA-87 over `SHA-512(X)` under the
    /// role's context (TIP-1193).
    pub fn sign_payload(&self, payload: &SlhDsaPayload) -> PrimitiveSignature {
        let context_len =
            u8::try_from(payload.context.len()).expect("TIP-1190 contexts are at most 255 bytes");
        // `ML-DSA.Sign` (FIPS 204 Algorithm 2): `M' = 0x00 || len(ctx) || ctx || M`.
        let signature = self.signing_key.expanded_key().sign_internal(
            &[
                &[0x00, context_len],
                payload.context,
                payload.ml_dsa_message().as_slice(),
            ],
            &B32::from(B256::random().0),
        );
        PrimitiveSignature::MlDsa87(MlDsa87Signature {
            public_key: self.public_key.clone(),
            signature: signature.encode().to_vec().into(),
        })
    }
}

#[async_trait::async_trait]
impl Signer<PrimitiveSignature> for TempoMlDsa87Signer {
    async fn sign_hash(&self, hash: &B256) -> alloy_signer::Result<PrimitiveSignature> {
        self.sign_hash_sync(hash)
    }

    fn address(&self) -> Address {
        self.address
    }

    fn chain_id(&self) -> Option<ChainId> {
        self.chain_id
    }

    fn set_chain_id(&mut self, chain_id: Option<ChainId>) {
        self.chain_id = chain_id;
    }
}

impl SignerSync<PrimitiveSignature> for TempoMlDsa87Signer {
    fn sign_hash_sync(&self, hash: &B256) -> alloy_signer::Result<PrimitiveSignature> {
        Ok(self.sign_payload(&SlhDsaPayload::message(*hash)))
    }

    fn chain_id_sync(&self) -> Option<ChainId> {
        self.chain_id
    }
}

impl NetworkWallet<TempoNetwork> for TempoMlDsa87Signer {
    fn default_signer_address(&self) -> Address {
        self.address
    }

    fn has_signer_for(&self, address: &Address) -> bool {
        *address == self.address
    }

    fn signer_addresses(&self) -> impl Iterator<Item = Address> {
        std::iter::once(self.address)
    }

    async fn sign_transaction_from(
        &self,
        sender: Address,
        tx: TempoTypedTransaction,
    ) -> alloy_signer::Result<TempoTxEnvelope> {
        if sender != self.address {
            return Err(alloy_signer::Error::other(format!(
                "ML-DSA-87 signer {} cannot sign for {sender}",
                self.address
            )));
        }
        let TempoTypedTransaction::AA(tx) = tx else {
            return Err(alloy_signer::Error::other(
                "ML-DSA-87 keys sign only Tempo transactions",
            ));
        };
        let mut signing_bytes = Vec::new();
        tx.encode_for_signing(&mut signing_bytes);
        let signature = self.sign_payload(&SlhDsaPayload::tx(&signing_bytes));
        Ok(tx.into_signed(TempoSignature::Primitive(signature)).into())
    }

    async fn sign_request(
        &self,
        request: TempoTransactionRequest,
    ) -> alloy_signer::Result<TempoTxEnvelope> {
        let sender = request.from().unwrap_or(self.address);
        let tx = request
            .build_unsigned()
            .map_err(alloy_signer::Error::other)?;
        self.sign_transaction_from(sender, tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::transaction::SignerRecoverable;
    use tempo_primitives::transaction::{Call, TempoTransaction};

    fn transaction() -> TempoTransaction {
        TempoTransaction {
            chain_id: 4217,
            gas_limit: 1_000_000,
            calls: vec![Call {
                to: Address::repeat_byte(0x11).into(),
                value: Default::default(),
                input: Bytes::from_static(&[0xab]),
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn signs_standalone_transactions() {
        let signer = TempoMlDsa87Signer::from_seed(&B256::repeat_byte(7));
        assert_eq!(signer.public_key().len(), 2_592);
        assert_eq!(
            signer.address(),
            derive_ml_dsa_87_address(signer.public_key())
        );
        assert_eq!(signer.seed(), B256::repeat_byte(7));

        let envelope = signer
            .sign_transaction_from(signer.address(), TempoTypedTransaction::AA(transaction()))
            .await
            .unwrap();
        let TempoTxEnvelope::AA(signed) = envelope else {
            panic!("expected a Tempo transaction")
        };
        assert!(signed.signature().is_post_quantum());
        assert_eq!(signed.recover_signer().unwrap(), signer.address());

        let other = Address::repeat_byte(1);
        assert!(
            signer
                .sign_transaction_from(other, TempoTypedTransaction::AA(transaction()))
                .await
                .is_err()
        );
    }

    #[test]
    fn hedged_message_signatures_recover_in_the_message_context() {
        let signer = TempoMlDsa87Signer::random();
        let hash = B256::repeat_byte(0x42);
        let first = signer.sign_hash_sync(&hash).unwrap();
        let second = signer.sign_hash_sync(&hash).unwrap();
        // Fresh randomness per signature; both verify.
        assert_ne!(first, second);
        for signature in [first, second] {
            assert_eq!(
                signature.recover_message_signer(&hash).unwrap(),
                signer.address()
            );
            assert!(signature.recover_tx_signer(&hash, hash.as_slice()).is_err());
        }
    }
}

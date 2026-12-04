//! What a transaction's signatures authorize it for.

use alloy_primitives::{Address, B256};
use tempo_primitives::{
    TempoTxEnvelope,
    transaction::{
        AccountSignature, ConfigurableAccountSignature, KeychainSignature, TempoSignature,
    },
};

use super::{Approval, Authority, Grant, Key, Quorum, Role, spec};

/// What `tx`'s signatures authorize it for; signers that don't recover are left out.
pub fn authority(tx: &TempoTxEnvelope, sender: Address) -> Authority {
    let mut authority = Authority {
        authorization_list: tx.authorization_list().is_some_and(|list| !list.is_empty())
            || tx
                .tempo_authorization_list()
                .is_some_and(|list| !list.is_empty()),
        ..Default::default()
    };
    let key = |role, account| Key { role, account };
    let TempoTxEnvelope::AA(aa) = tx else {
        authority.keys.push(key(Role::Sender, sender));
        return authority;
    };
    let signature_hash = aa.signature_hash();
    match aa.signature() {
        TempoSignature::Primitive(_) => authority.keys.push(key(Role::Sender, sender)),
        TempoSignature::ConfigurableAccount(signature) => {
            authority
                .quorums
                .extend(quorum(Role::Sender, signature, signature_hash));
        }
        TempoSignature::Keychain(keychain) => {
            authority.access_key_type = Some(keychain.signature.signature_type().into());
            match &keychain.signature {
                AccountSignature::ConfigurableAccount(signature) => {
                    let inner =
                        KeychainSignature::signing_hash(signature_hash, keychain.user_address);
                    authority
                        .quorums
                        .extend(quorum(Role::AccessKey, signature, inner));
                }
                AccountSignature::Primitive(_) => {
                    if let Ok(key_id) = keychain.key_id(&signature_hash) {
                        authority.keys.push(key(Role::AccessKey, key_id));
                    }
                }
            }
        }
    }
    let inner = aa.tx();
    if let Some(grant) = &inner.key_authorization {
        authority.grant = Some(Grant {
            key_type: grant.key_type.into(),
            key_id: grant.key_id,
        });
        match grant.signature() {
            AccountSignature::ConfigurableAccount(signature) => {
                let digest = grant.signature_hash();
                authority
                    .quorums
                    .extend(quorum(Role::KeyAuthorization, signature, digest));
            }
            AccountSignature::Primitive(_) => {
                if let Ok(signer) = grant.recover_signer() {
                    authority.keys.push(key(Role::KeyAuthorization, signer));
                }
            }
        }
    }
    if inner.fee_payer_signature.is_some()
        && let Ok(fee_payer) = tx.fee_payer(sender)
    {
        authority.keys.push(key(Role::FeePayer, fee_payer));
    }
    authority
}

/// `signature`'s quorum, its approvals recovered over the TIP-1107 digest, or `None` for a
/// TIP-1190 `configV1` configuration, which the TIP-1107 model does not cover.
fn quorum(
    role: Role,
    signature: &ConfigurableAccountSignature,
    inner_digest: B256,
) -> Option<Quorum> {
    let account = signature.account();
    let digest = signature.digest(inner_digest);
    Some(Quorum {
        role,
        account,
        config: spec::from_primitive(signature.config().as_v0()?),
        approvals: signature
            .signatures()
            .iter()
            .map(|approval| Approval {
                // A `configV0` owner ID is `0x00 * 12 || address`.
                owner: approval
                    .approval_owner(&digest)
                    .ok()
                    .map(Address::from_word),
                len: approval.encoded_length(),
                slh_dsa: approval.is_slh_dsa(),
            })
            .collect(),
    })
}

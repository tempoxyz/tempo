//! The private zone: deposits into it, and what its holders and its operator see.

use std::time::Duration;

use alloy::{
    primitives::{Address, B256, Bytes, U256, hex, keccak256},
    signers::{SignerSync as _, local::PrivateKeySigner},
};
use eyre::{Result, WrapErr as _, eyre};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tempo_alloy::primitives::transaction::Call;
use tempo_contracts::{
    precompiles::ITIP20,
    zones::{DepositPayload, ZonePortal},
};
use zone_precompiles::ecies::encrypt_deposit;

use crate::{
    board::unix_now,
    wallet::{Wallet, call},
};

/// Header the private RPC reads the caller from.
const AUTHORIZATION: HeaderName = HeaderName::from_static("x-authorization-token");

/// How long a holder's access to the private RPC lasts.
const ACCESS_TIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Header with which `key` proves to the private RPC of a zone who is asking.
///
/// The token is `signature || version || zone id || chain id || issued at || expires at`.
pub fn access_header(key: &PrivateKeySigner, zone_id: u32, chain_id: u64) -> Result<HeaderMap> {
    let issued_at = unix_now();
    let fields = [
        &[0u8][..],
        &zone_id.to_be_bytes(),
        &chain_id.to_be_bytes(),
        &issued_at.to_be_bytes(),
        &(issued_at + ACCESS_TIME.as_secs()).to_be_bytes(),
    ]
    .concat();
    let mut message = b"TempoZoneRPC".to_vec();
    message.resize(32, 0);
    message.extend_from_slice(&fields);
    let signature = key.sign_hash_sync(&keccak256(message))?;
    let token = hex::encode([signature.as_rsy().as_slice(), &fields].concat());
    let mut value = HeaderValue::from_str(&token)?;
    value.set_sensitive(true);
    Ok(HeaderMap::from_iter([(AUTHORIZATION, value)]))
}

/// The calls with which the account of `sender` on Tempo brings `amount` of `token` to the same
/// account in the zone behind `portal`. Tempo sees the amount but not who gets it.
pub async fn deposit_calls(
    sender: &Wallet,
    portal: Address,
    token: Address,
    amount: U256,
) -> Result<Vec<Call>> {
    let account = sender.address();
    let (key, key_index) = ZonePortal::new(portal, sender.provider())
        .encryption_key()
        .await
        .wrap_err("the portal has no encryption key")?;
    let parity = key
        .normalized_y_parity()
        .ok_or_else(|| eyre!("the portal's encryption key has the parity {}", key.yParity))?;
    let encrypted = encrypt_deposit(
        &key.x,
        parity,
        account,
        B256::ZERO,
        account,
        portal,
        key_index,
    )
    .ok_or_else(|| eyre!("the portal's encryption key is not a point"))?;
    Ok(vec![
        call(
            token,
            ITIP20::approveCall {
                spender: portal,
                amount,
            },
        ),
        call(
            portal,
            ZonePortal::depositCall {
                token,
                amount: amount.saturating_to(),
                keyIndex: key_index,
                encrypted: DepositPayload {
                    ephemeralPubkeyX: encrypted.eph_pub_x,
                    ephemeralPubkeyYParity: encrypted.eph_pub_y_parity,
                    ciphertext: Bytes::from(encrypted.ciphertext),
                    nonce: encrypted.nonce.into(),
                    tag: encrypted.tag.into(),
                },
                tempoRefundRecipient: account,
            },
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::Signature;

    #[test]
    fn the_access_token_names_the_zone_and_recovers_to_the_holder() -> Result<()> {
        let key = PrivateKeySigner::random();
        let headers = access_header(&key, 7, 4_217_000_007)?;
        let token = hex::decode(headers[AUTHORIZATION].to_str()?)?;
        let (signature, fields) = token.split_at(65);

        assert_eq!(fields.len(), 29);
        assert_eq!(fields[0], 0);
        assert_eq!(fields[1..5], 7u32.to_be_bytes());
        assert_eq!(fields[5..13], 4_217_000_007u64.to_be_bytes());

        let mut message = b"TempoZoneRPC".to_vec();
        message.resize(32, 0);
        message.extend_from_slice(fields);
        assert_eq!(
            Signature::from_raw(signature)?.recover_address_from_prehash(&keccak256(message))?,
            key.address()
        );
        Ok(())
    }
}

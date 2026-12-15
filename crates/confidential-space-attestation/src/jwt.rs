//! Strict compact-JWS parsing.

use alloc::{string::String, vec::Vec};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;

use crate::{Claims, FormatError, MAX_CHAIN_LENGTH, MAX_TOKEN_SIZE, ParsedToken};

#[derive(Deserialize)]
struct Header {
    alg: String,
    x5c: Vec<String>,
    #[serde(default)]
    crit: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct RawClaims {
    iss: String,
    nbf: u64,
    exp: u64,
    secboot: bool,
    hwmodel: String,
    swname: String,
    dbgstat: String,
    eat_nonce: Nonce,
    submods: Submods,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Nonce {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Submods {
    container: Container,
    confidential_space: ConfidentialSpace,
}

#[derive(Deserialize)]
struct Container {
    image_digest: String,
}

#[derive(Deserialize)]
struct ConfidentialSpace {
    support_attributes: Vec<String>,
}

/// Parses a compact-serialized RS256 token with an `x5c` chain.
///
/// Base64 must be canonical: unpadded base64url for JWS segments and padded standard base64 for
/// `x5c`. Duplicate claim or header names are rejected.
pub fn parse_token(token: &[u8]) -> Result<ParsedToken, FormatError> {
    if token.len() > MAX_TOKEN_SIZE {
        return Err(FormatError::TokenTooLarge);
    }
    let mut segments = token.split(|byte| *byte == b'.');
    let (Some(header), Some(payload), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(FormatError::InvalidCompactSerialization);
    };

    let decode = |segment: &[u8]| {
        URL_SAFE_NO_PAD
            .decode(segment)
            .map_err(|_| FormatError::InvalidBase64)
    };
    let header: Header =
        serde_json::from_slice(&decode(header)?).map_err(|_| FormatError::InvalidHeader)?;
    if header.alg != "RS256" {
        return Err(FormatError::UnsupportedAlgorithm);
    }
    if header.crit.is_some() {
        return Err(FormatError::CriticalHeader);
    }
    if !(2..=MAX_CHAIN_LENGTH).contains(&header.x5c.len()) {
        return Err(FormatError::InvalidChainLength);
    }
    let chain = header
        .x5c
        .iter()
        .map(|certificate| {
            STANDARD
                .decode(certificate)
                .map_err(|_| FormatError::InvalidBase64)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let raw: RawClaims =
        serde_json::from_slice(&decode(payload)?).map_err(|_| FormatError::InvalidClaims)?;
    let nonces = match raw.eat_nonce {
        Nonce::One(nonce) => alloc::vec![nonce],
        Nonce::Many(nonces) => nonces,
    };

    let signing_input_len = header_len(token);
    Ok(ParsedToken {
        signing_input: token[..signing_input_len].to_vec(),
        signature: decode(signature)?,
        chain,
        claims: Claims {
            issuer: raw.iss,
            not_before: raw.nbf,
            expires_at: raw.exp,
            secure_boot: raw.secboot,
            hw_model: raw.hwmodel,
            software_name: raw.swname,
            debug_status: raw.dbgstat,
            support_attributes: raw.submods.confidential_space.support_attributes,
            image_digest: raw.submods.container.image_digest,
            nonces,
        },
    })
}

/// Length of `header.payload`, the JWS signing input.
fn header_len(token: &[u8]) -> usize {
    token
        .iter()
        .rposition(|byte| *byte == b'.')
        .expect("token has three segments")
}

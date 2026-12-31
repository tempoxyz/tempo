//! Read-only hooks for registered configurable accounts.

use crate::{
    charge_input_cost, dispatch::ABI_DECODER_MEMORY_LIMIT, input_cost,
    signature_verifier::SignatureVerifier, storage::StorageCtx, view,
};
use alloy::{
    primitives::{Address, B256, Bytes, FixedBytes},
    sol_types::{SolCall, abi::AbiDecoderConfig},
};
use evm2::{
    evm::precompile::PrecompileOutput,
    precompiles::{PrecompileError, PrecompileResult},
};
use tempo_contracts::precompiles::configurable_account::{
    IConfigurableAccountShim, ILegacyERC1271,
};

// ERC-1271 and ERC-721 callers may append data or omit padding on the final `bytes`.
// Match Solidity by accepting both while rejecting truncated values.
const DECODER_CONFIG: AbiDecoderConfig = AbiDecoderConfig::new()
    .memory_limit(ABI_DECODER_MEMORY_LIMIT)
    .validate(true);

/// Executes the account shim in `account`'s call context without writing state.
pub fn call(account: Address, input: &[u8]) -> PrecompileResult {
    if let Some(err) = charge_input_cost(&mut StorageCtx, input) {
        return err;
    }
    if input.is_empty() {
        return Ok(PrecompileOutput::new(Bytes::new()));
    }
    if input.starts_with(&IConfigurableAccountShim::isValidSignatureCall::SELECTOR) {
        let call = decode_hook::<IConfigurableAccountShim::isValidSignatureCall>(input)?;
        return view(call, |call| {
            verify_signature(
                account,
                call.hash,
                &call.signature,
                IConfigurableAccountShim::isValidSignatureCall::SELECTOR,
            )
        });
    }
    if input.starts_with(&ILegacyERC1271::isValidSignatureCall::SELECTOR)
        && StorageCtx.spec().is_t16()
    {
        let call = decode_hook::<ILegacyERC1271::isValidSignatureCall>(input)?;
        return view(call, |call| {
            verify_signature(
                account,
                StorageCtx.keccak256(&call.data)?,
                &call.signature,
                ILegacyERC1271::isValidSignatureCall::SELECTOR,
            )
        });
    }
    if input.starts_with(&IConfigurableAccountShim::onERC721ReceivedCall::SELECTOR) {
        decode_hook::<IConfigurableAccountShim::onERC721ReceivedCall>(input)?;
        return Ok(PrecompileOutput::new(
            IConfigurableAccountShim::onERC721ReceivedCall::abi_encode_returns(
                &FixedBytes::<4>::from(IConfigurableAccountShim::onERC721ReceivedCall::SELECTOR),
            )
            .into(),
        ));
    }
    Err(PrecompileError::Revert(Bytes::new()))
}

fn decode_hook<T: SolCall>(input: &[u8]) -> Result<T, PrecompileError> {
    T::abi_decode_with_config(input, DECODER_CONFIG)
        .map_err(|_| PrecompileError::Revert(Bytes::new()))
}

fn verify_signature(
    account: Address,
    hash: B256,
    signature: &[u8],
    magic: [u8; 4],
) -> crate::Result<FixedBytes<4>> {
    // Match the verifier entrypoint's costs: its input carries one more word, `account`.
    StorageCtx.deduct_gas(input_cost(StorageCtx.spec(), 32)?)?;
    let valid = SignatureVerifier::new().verify_configurable_account(account, hash, signature)?;
    Ok(if valid { magic } else { [0xff; 4] }.into())
}

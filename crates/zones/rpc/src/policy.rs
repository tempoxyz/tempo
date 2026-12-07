//! Privacy policy enforcement helpers.
//!
//! Shared by [`ZoneRpcApi`](crate::ZoneRpcApi) implementations.

use alloy_consensus::transaction::SignerRecoverable;
use alloy_eips::eip2718::Decodable2718;
use alloy_network::TransactionBuilder;
use alloy_primitives::{Address, TxKind};
use alloy_sol_types::SolCall;
use tempo_alloy::rpc::TempoTransactionRequest;
use tempo_contracts::{
    precompiles::{
        ACCOUNT_KEYCHAIN_ADDRESS, ITIP20, NONCE_PRECOMPILE_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS,
        STORAGE_CREDITS_ADDRESS,
    },
    zones::{
        IZoneAddressRegistry, IZoneInbox, IZoneOutbox, ZONE_ADDRESS_REGISTRY_ADDRESS,
        ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
    },
};
use tempo_primitives::{TempoTxEnvelope, is_tip20_prefix, transaction::FEE_PAYER_SIGNATURE_MARKER};
use zone_primitives::constants::CONTRACT_DEPLOYER_ALLOWLIST;

use crate::{auth::AuthContext, types::JsonRpcError};

/// Enforce all redacted RPC authorization rules for simulation-style requests.
pub fn enforce_authorized(
    request: &mut TempoTransactionRequest,
    auth: &AuthContext,
) -> Result<(), JsonRpcError> {
    enforce_from(request, auth)?;
    enforce_contract_creation(request, auth.caller)
}

/// Whether `caller` may derive a TIP-1094 master ID's addresses and read its registration: it is
/// the master ID's recipient or its nonzero creator. A zero caller never qualifies, so an
/// unregistered ID (zero recipient and creator) matches no one.
pub fn is_registration_party(caller: Address, recipient: Address, creator: Address) -> bool {
    !caller.is_zero() && (caller == recipient || caller == creator)
}

/// Refuse simulations of TIP-1094 `registerMaster` unless the caller is its recipient or its
/// named creator.
///
/// Its return value is the recipient's existing master ID, or the next sequential one, so a
/// simulation for someone else reveals their registrations and the registration count. Submitting
/// a registration on someone else's behalf is still allowed; only simulating one is refused.
pub fn enforce_registration_party(
    request: &TempoTransactionRequest,
    caller: Address,
) -> Result<(), JsonRpcError> {
    let registers_other = |to: Option<Address>, input: &[u8]| {
        to == Some(ZONE_ADDRESS_REGISTRY_ADDRESS)
            && IZoneAddressRegistry::registerMasterCall::abi_decode(input)
                .is_ok_and(|call| !is_registration_party(caller, call.recipient, call.creator))
    };
    let outer = registers_other(
        request.inner.to.and_then(|to| to.to().copied()),
        request
            .inner
            .input
            .input()
            .map(|input| input.as_ref())
            .unwrap_or_default(),
    );
    let inner = request
        .calls
        .iter()
        .any(|call| registers_other(call.to.to().copied(), &call.input));
    if outer || inner {
        return Err(JsonRpcError::invalid_params(
            "registerMaster can only be simulated for the caller",
        ));
    }
    Ok(())
}

/// Whether every target of `request` is allowed when simulating as another readable account `from`.
///
/// Limits delegated simulations to account-scoped precompiles and user-initiated withdrawal/refund
/// calls so `ZoneIdentity`, `ZoneAddressRegistry`, sequencer-only views, and deployed contracts
/// stay bound to the authenticated caller. Rejects non-marker `fee_payer_signature` values so
/// delegated simulations cannot debit another sponsor, and allows TIP-20 `transferFrom` /
/// `transferFromWithMemo` only when their owner argument equals `from`.
pub fn is_delegated_simulation_request(request: &TempoTransactionRequest, from: Address) -> bool {
    if !matches!(
        request.fee_payer_signature,
        None | Some(FEE_PAYER_SIGNATURE_MARKER)
    ) {
        return false;
    }
    let allowed = |to: TxKind, input: &[u8]| {
        let Some(target) = to.to().copied() else {
            return false;
        };
        let selector = input.get(..4);
        if is_tip20_prefix(target) {
            return match selector {
                Some(s) if s == ITIP20::transferFromCall::SELECTOR => {
                    ITIP20::transferFromCall::abi_decode_validate(input)
                        .is_ok_and(|call| call.from == from)
                }
                Some(s) if s == ITIP20::transferFromWithMemoCall::SELECTOR => {
                    ITIP20::transferFromWithMemoCall::abi_decode_validate(input)
                        .is_ok_and(|call| call.from == from)
                }
                _ => true,
            };
        }
        matches!(
            target,
            NONCE_PRECOMPILE_ADDRESS
                | ACCOUNT_KEYCHAIN_ADDRESS
                | STORAGE_CREDITS_ADDRESS
                | RECEIVE_POLICY_GUARD_ADDRESS
        ) || (target == ZONE_OUTBOX_ADDRESS
            && (selector == Some(IZoneOutbox::requestWithdrawal_0Call::SELECTOR.as_slice())
                || selector == Some(IZoneOutbox::requestWithdrawal_1Call::SELECTOR.as_slice())))
            || (target == ZONE_INBOX_ADDRESS
                && selector == Some(IZoneInbox::claimRefundCall::SELECTOR.as_slice()))
    };
    let outer_input = request
        .inner
        .input
        .input()
        .map(|input| input.as_ref())
        .unwrap_or_default();
    if request.calls.is_empty() {
        request.inner.to.is_some_and(|to| allowed(to, outer_input))
    } else {
        request.inner.to.is_none_or(|to| allowed(to, outer_input))
            && request
                .calls
                .iter()
                .all(|call| allowed(call.to, &call.input))
    }
}

/// Enforce that `from` matches the authenticated caller.
///
/// - If `from` is omitted, sets it to `auth.caller`.
/// - If present and mismatched, returns `-32004 Account mismatch`.
pub fn enforce_from(
    request: &mut TempoTransactionRequest,
    auth: &AuthContext,
) -> Result<(), JsonRpcError> {
    match TransactionBuilder::from(request as &TempoTransactionRequest) {
        Some(from) if from != auth.caller => Err(JsonRpcError::account_mismatch()),
        None => {
            request.set_from(auth.caller);
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Apply the protocol contract-deployer allowlist to create-style transaction requests.
///
/// Plain Ethereum-style create requests (`to = null`) and Tempo AA calls to `TxKind::Create`
/// are rejected with `-32602 Invalid params` unless the caller is a protocol-allowed deployer.
pub fn enforce_contract_creation(
    request: &TempoTransactionRequest,
    caller: Address,
) -> Result<(), JsonRpcError> {
    enforce_contract_creation_with_allowlist(request, caller, CONTRACT_DEPLOYER_ALLOWLIST)
}

fn enforce_contract_creation_with_allowlist(
    request: &TempoTransactionRequest,
    caller: Address,
    allowlist: &[Address],
) -> Result<(), JsonRpcError> {
    if allowlist.contains(&caller) {
        return Ok(());
    }

    let outer_create = request.inner.to.is_some_and(|to| to.is_create());
    let implicit_plain_create = request.calls.is_empty() && request.inner.to.is_none();
    let tempo_create = request.calls.iter().any(|call| call.to.is_create());
    if outer_create || implicit_plain_create || tempo_create {
        return Err(JsonRpcError::invalid_params(
            "contract creation not supported on zones",
        ));
    }

    Ok(())
}

/// Decode a raw transaction and verify the recovered sender matches the
/// authenticated caller. Returns `-32003 Transaction rejected` on mismatch.
pub fn verify_raw_tx_sender(data: &[u8], auth: &AuthContext) -> Result<(), JsonRpcError> {
    let tx = TempoTxEnvelope::decode_2718_exact(data)
        .map_err(|_| JsonRpcError::invalid_params("failed to decode transaction"))?;

    let sender = tx
        .recover_signer()
        .map_err(|_| JsonRpcError::invalid_params("invalid transaction signature"))?;

    if sender != auth.caller {
        return Err(JsonRpcError::transaction_rejected());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, Bytes, U256};
    use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
    use tempo_contracts::{
        precompiles::{PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS},
        zones::ZONE_IDENTITY_ADDRESS,
    };
    use tempo_primitives::transaction::Call;
    use test_case::test_case;

    fn call_target(byte: u8) -> TxKind {
        TxKind::Call(Address::repeat_byte(byte))
    }

    fn call_request(to: Option<TxKind>) -> TempoTransactionRequest {
        TempoTransactionRequest {
            inner: TransactionRequest {
                to,
                input: TransactionInput::new(Bytes::default()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn contract_creation_policy_allows_standard_call_request() {
        let request = call_request(Some(call_target(0x11)));
        assert!(enforce_contract_creation(&request, Address::repeat_byte(0x01)).is_ok());
    }

    #[test]
    fn contract_creation_policy_rejects_plain_create_request() {
        let request = call_request(None);
        let err = enforce_contract_creation(&request, Address::repeat_byte(0x01)).unwrap_err();
        assert_eq!(err.code, -32602);
        assert_eq!(err.message, "contract creation not supported on zones");
    }

    #[test]
    fn contract_creation_policy_rejects_explicit_outer_create_request() {
        let request = call_request(Some(TxKind::Create));
        let err = enforce_contract_creation(&request, Address::repeat_byte(0x01)).unwrap_err();
        assert_eq!(err.code, -32602);
        assert_eq!(err.message, "contract creation not supported on zones");
    }

    #[test]
    fn contract_creation_policy_allows_tempo_calls_without_outer_to() {
        let mut request = call_request(None);
        request.calls = vec![Call {
            to: call_target(0x22),
            value: U256::ZERO,
            input: Bytes::default(),
        }];

        assert!(enforce_contract_creation(&request, Address::repeat_byte(0x01)).is_ok());
    }

    #[test]
    fn contract_creation_policy_rejects_tempo_create_call() {
        let mut request = call_request(None);
        request.calls = vec![Call {
            to: TxKind::Create,
            value: U256::ZERO,
            input: Bytes::default(),
        }];

        let err = enforce_contract_creation(&request, Address::repeat_byte(0x01)).unwrap_err();
        assert_eq!(err.code, -32602);
        assert_eq!(err.message, "contract creation not supported on zones");
    }

    #[test]
    fn contract_creation_policy_allows_designated_deployer() {
        let caller = Address::repeat_byte(0x11);
        let request = call_request(None);

        assert!(enforce_contract_creation_with_allowlist(&request, caller, &[]).is_err());
        assert!(enforce_contract_creation_with_allowlist(&request, caller, &[caller]).is_ok());
    }

    #[test]
    fn simulating_register_master_for_another_recipient_is_refused() {
        let caller = Address::repeat_byte(0x11);
        let call = |recipient: Address, creator: Address| {
            let mut request = TempoTransactionRequest::default();
            request.inner.to = Some(alloy_primitives::TxKind::Call(
                ZONE_ADDRESS_REGISTRY_ADDRESS,
            ));
            request.inner.input = alloy_rpc_types_eth::TransactionInput::new(
                IZoneAddressRegistry::registerMasterCall {
                    recipient,
                    creator,
                    salt: alloy_primitives::B256::ZERO,
                }
                .abi_encode()
                .into(),
            );
            request
        };
        const REFUSED: &str = "registerMaster can only be simulated for the caller";
        let other = Address::repeat_byte(0x22);
        assert!(enforce_registration_party(&call(caller, Address::ZERO), caller).is_ok());
        assert!(enforce_registration_party(&call(other, caller), caller).is_ok());
        assert_eq!(
            enforce_registration_party(&call(other, Address::ZERO), caller)
                .unwrap_err()
                .message,
            REFUSED
        );
        assert_eq!(
            enforce_registration_party(&call(other, Address::repeat_byte(0x33)), caller)
                .unwrap_err()
                .message,
            REFUSED
        );
    }

    #[test_case(Some(TxKind::Call(PATH_USD_ADDRESS)), &[] => true)]
    #[test_case(Some(TxKind::Call(NONCE_PRECOMPILE_ADDRESS)), &[] => true)]
    #[test_case(Some(TxKind::Call(ACCOUNT_KEYCHAIN_ADDRESS)), &[] => true)]
    #[test_case(Some(TxKind::Call(STORAGE_CREDITS_ADDRESS)), &[] => true)]
    #[test_case(Some(TxKind::Call(RECEIVE_POLICY_GUARD_ADDRESS)), &[] => true)]
    #[test_case(Some(TxKind::Call(ZONE_OUTBOX_ADDRESS)), &IZoneOutbox::requestWithdrawal_0Call::SELECTOR => true)]
    #[test_case(Some(TxKind::Call(ZONE_OUTBOX_ADDRESS)), &IZoneOutbox::requestWithdrawal_1Call::SELECTOR => true)]
    #[test_case(Some(TxKind::Call(ZONE_OUTBOX_ADDRESS)), &IZoneOutbox::getPendingWithdrawalsCall::SELECTOR => false)]
    #[test_case(Some(TxKind::Call(ZONE_OUTBOX_ADDRESS)), &[] => false)]
    #[test_case(Some(TxKind::Call(ZONE_INBOX_ADDRESS)), &IZoneInbox::claimRefundCall::SELECTOR => true)]
    #[test_case(Some(TxKind::Call(ZONE_INBOX_ADDRESS)), &IZoneInbox::refundsCall::SELECTOR => false)]
    #[test_case(Some(TxKind::Call(ZONE_IDENTITY_ADDRESS)), &[] => false)]
    #[test_case(Some(TxKind::Call(ZONE_ADDRESS_REGISTRY_ADDRESS)), &[] => false)]
    #[test_case(Some(TxKind::Call(TIP403_REGISTRY_ADDRESS)), &[] => false)]
    #[test_case(Some(call_target(0x42)), &[] => false)]
    #[test_case(Some(TxKind::Create), &[] => false)]
    #[test_case(None, &[] => false)]
    fn delegated_simulation_request_single_target(to: Option<TxKind>, input: &[u8]) -> bool {
        let mut request = call_request(to);
        request.inner.input = TransactionInput::new(Bytes::copy_from_slice(input));
        is_delegated_simulation_request(&request, Address::repeat_byte(0x01))
    }

    #[test]
    fn delegated_simulation_request_tip20_transfer_from() {
        let from = Address::repeat_byte(0x01);
        let other = Address::repeat_byte(0x02);
        let req_with = |input: Vec<u8>| {
            let mut request = call_request(Some(TxKind::Call(PATH_USD_ADDRESS)));
            request.inner.input = TransactionInput::new(Bytes::from(input));
            request
        };

        let self_transfer = ITIP20::transferFromCall {
            from,
            to: other,
            amount: U256::from(1),
        }
        .abi_encode();
        assert!(is_delegated_simulation_request(
            &req_with(self_transfer),
            from
        ));

        let other_transfer = ITIP20::transferFromCall {
            from: other,
            to: from,
            amount: U256::from(1),
        }
        .abi_encode();
        assert!(!is_delegated_simulation_request(
            &req_with(other_transfer),
            from
        ));

        let self_memo = ITIP20::transferFromWithMemoCall {
            from,
            to: other,
            amount: U256::from(1),
            memo: B256::ZERO,
        }
        .abi_encode();
        assert!(is_delegated_simulation_request(&req_with(self_memo), from));

        let other_memo = ITIP20::transferFromWithMemoCall {
            from: other,
            to: from,
            amount: U256::from(1),
            memo: B256::ZERO,
        }
        .abi_encode();
        assert!(!is_delegated_simulation_request(
            &req_with(other_memo),
            from
        ));

        // Truncated and non-canonically padded transferFrom calldata fail closed.
        assert!(!is_delegated_simulation_request(
            &req_with(ITIP20::transferFromCall::SELECTOR.to_vec()),
            from
        ));
        let mut dirty_padding = ITIP20::transferFromCall {
            from,
            to: other,
            amount: U256::from(1),
        }
        .abi_encode();
        dirty_padding[4] = 1;
        assert!(!is_delegated_simulation_request(
            &req_with(dirty_padding),
            from
        ));
    }

    #[test]
    fn delegated_simulation_request_aa_batches() {
        let from = Address::repeat_byte(0x01);
        let other = Address::repeat_byte(0x02);
        let mut request = call_request(None);
        request.calls = vec![
            Call {
                to: TxKind::Call(PATH_USD_ADDRESS),
                value: U256::ZERO,
                input: Bytes::default(),
            },
            Call {
                to: TxKind::Call(ZONE_OUTBOX_ADDRESS),
                value: U256::ZERO,
                input: Bytes::copy_from_slice(&IZoneOutbox::requestWithdrawal_1Call::SELECTOR),
            },
        ];
        assert!(is_delegated_simulation_request(&request, from));

        // Any disallowed call in the batch rejects the whole request.
        let mut with_other_transfer_from = request.clone();
        with_other_transfer_from.calls.push(Call {
            to: TxKind::Call(PATH_USD_ADDRESS),
            value: U256::ZERO,
            input: Bytes::from(
                ITIP20::transferFromCall {
                    from: other,
                    to: from,
                    amount: U256::from(1),
                }
                .abi_encode(),
            ),
        });
        assert!(!is_delegated_simulation_request(
            &with_other_transfer_from,
            from
        ));

        request.calls.push(Call {
            to: TxKind::Call(ZONE_IDENTITY_ADDRESS),
            value: U256::ZERO,
            input: Bytes::default(),
        });
        assert!(!is_delegated_simulation_request(&request, from));
    }

    #[test]
    fn delegated_simulation_request_fee_payer_signature() {
        let from = Address::repeat_byte(0x01);
        let mut request = call_request(Some(TxKind::Call(ZONE_OUTBOX_ADDRESS)));
        request.inner.input = TransactionInput::new(Bytes::copy_from_slice(
            &IZoneOutbox::requestWithdrawal_0Call::SELECTOR,
        ));
        assert!(is_delegated_simulation_request(&request, from));

        // The sponsor gas-estimation marker carries no sponsor and is stripped before execution.
        request.fee_payer_signature = Some(FEE_PAYER_SIGNATURE_MARKER);
        assert!(is_delegated_simulation_request(&request, from));

        // Any real fee payer signature is rejected.
        request.fee_payer_signature = Some(alloy_primitives::Signature::new(
            U256::from(1),
            U256::from(1),
            false,
        ));
        assert!(!is_delegated_simulation_request(&request, from));
    }
}

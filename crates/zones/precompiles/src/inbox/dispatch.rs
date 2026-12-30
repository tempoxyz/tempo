//! ABI dispatch for the [`ZoneInbox`] precompile.

use alloc::vec::Vec;

use alloy_primitives::{Address, Bytes};
use evm2::precompiles::{PrecompileError, PrecompileResult};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::zones::{DepositType, IZoneInbox, QueuedDeposit};
use tempo_precompiles::{
    EncodePrecompileResult, charge_input_cost, dispatch, dispatch::typed, storage::Handler, view,
};
use zone_primitives::constants::TEMPO_STATE_ADDRESS;

use super::ZoneInbox;
use crate::storage::{L1State, L1StorageReader};

impl ZoneInbox {
    /// Dispatch an Inbox ABI call using execution-local L1 state.
    pub(crate) fn call<P>(
        &mut self,
        l1: &L1State<P>,
        calldata: &[u8],
        msg_sender: Address,
    ) -> PrecompileResult
    where
        P: L1StorageReader,
    {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(
            calldata,
            |call| match call {
                IZoneInbox::IZoneInboxCalls {
                    processedDepositQueueHash(call) => {
                        view(call, |_| self.processed_deposit_queue_hash.read())
                    },
                    processedDepositNumber(call) => {
                        view(call, |_| self.processed_deposit_number.read())
                    },
                    processedTokenEnablementHash(call) => {
                        view(call, |_| self.processed_token_enablement_hash.read())
                    },
                    #[schedule(since = T13)]
                    processedEnabledTokenCount(call) => {
                        view(call, |_| self.processed_enabled_token_count.read())
                    },
                    tempoPortal(call) => view(call, |_| Ok(l1.portal())),
                    tempoState(call) => view(call, |_| Ok(TEMPO_STATE_ADDRESS)),
                    refunds(call) => typed::view(call, |call| {
                       self.view_refund(l1, msg_sender, call.token, call.owner)
                    }),
                    claimRefund(call) => crate::dispatch::mutate(call, msg_sender, |caller, call| {
                        self.claim_refund(caller, call.token)
                    }),
                    advanceTempo_0(call) => {
                        if names_later_entry_type(self.storage.spec(), &call.deposits) {
                            Err(PrecompileError::Revert(Bytes::new()))
                        } else if self.storage.is_static() {
                            self.storage.revert_result(Bytes::new())
                        } else {
                            let call = IZoneInbox::advanceTempo_1Call {
                                header: call.header,
                                deposits: call.deposits,
                                decryptions: call.decryptions,
                                symmetricOpenings: Vec::new(),
                                enabledTokens: call.enabledTokens,
                            };
                            self.advance_tempo(l1, l1.portal(), msg_sender, call)
                                .encode_precompile_result(|()| Bytes::new())
                        }
                    },
                    #[schedule(since = T15)]
                    advanceTempo_1(call) => {
                        if names_later_entry_type(self.storage.spec(), &call.deposits) {
                            Err(PrecompileError::Revert(Bytes::new()))
                        } else if self.storage.is_static() {
                            self.storage.revert_result(Bytes::new())
                        } else {
                            self.advance_tempo(l1, l1.portal(), msg_sender, call)
                                .encode_precompile_result(|()| Bytes::new())
                        }
                    },
                    #[schedule(since = T15)]
                    initializeVirtualAddressKey(call) => {
                        if self.storage.is_static() {
                            self.storage.revert_result(Bytes::new())
                        } else {
                            self.initialize_virtual_address_key(msg_sender, call.version, call.key)
                                .encode_precompile_result(|()| Bytes::new())
                        }
                    },
                    #[schedule(since = T13)]
                    advanceTempoHeaders(call) => {
                        if self.storage.is_static() {
                            self.storage.revert_result(Bytes::new())
                        } else {
                            self.advance_tempo_headers(l1, msg_sender, call)
                                .encode_precompile_result(|()| Bytes::new())
                        }
                    },
                }
            },
        )
    }
}

/// Whether strict decoding at `spec` would have rejected `deposits`, because one of them names an
/// entry type that a later hardfork added to the enum.
///
/// From T11 strict decoding rejected such calldata with an empty revert for every caller. Before T11
/// it decoded as invalid and reached `advance_tempo`, whose caller check and deposit decoding still
/// reproduce that result.
fn names_later_entry_type(spec: TempoHardfork, deposits: &[QueuedDeposit]) -> bool {
    spec.is_t11()
        && deposits.iter().any(|deposit| match deposit.depositType {
            DepositType::SymmetricDeposit => !spec.is_t15(),
            DepositType::Distribution | DepositType::ForcedWithdrawal => !spec.is_t17(),
            _ => false,
        })
}

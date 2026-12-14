//! System transactions for zone blocks.

use alloy_consensus::{SignableTransaction as _, TxLegacy};
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use reth_primitives_traits::Recovered;
use tempo_contracts::zones::{DecryptionData, EnabledToken, IZoneInbox, QueuedDeposit};
use tempo_primitives::{
    TempoHeader, TempoTxEnvelope,
    transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
};
use zone_primitives::constants::ZONE_INBOX_ADDRESS;

/// Builds the system `advanceTempo` transaction that opens a zone block, importing `header` with
/// its deposits, their decryptions and the tokens it enables, as the sequencer's payload builder
/// does.
pub fn advance_tempo_tx(
    header: &TempoHeader,
    deposits: Vec<QueuedDeposit>,
    decryptions: Vec<DecryptionData>,
    enabled_tokens: Vec<EnabledToken>,
    chain_id: u64,
) -> Recovered<TempoTxEnvelope> {
    system_tx(
        chain_id,
        ZONE_INBOX_ADDRESS,
        IZoneInbox::advanceTempoCall {
            header: alloy_rlp::encode(header).into(),
            deposits,
            decryptions,
            enabledTokens: enabled_tokens,
        },
    )
}

/// Wraps a zone system call in the sequencer's zero-cost legacy envelope.
pub fn system_tx(chain_id: u64, to: Address, call: impl SolCall) -> Recovered<TempoTxEnvelope> {
    let tx = TxLegacy {
        chain_id: Some(chain_id),
        nonce: 0,
        gas_price: 0,
        gas_limit: 0,
        to: to.into(),
        value: U256::ZERO,
        input: call.abi_encode().into(),
    };

    Recovered::new_unchecked(
        TempoTxEnvelope::Legacy(tx.into_signed(TEMPO_SYSTEM_TX_SIGNATURE)),
        TEMPO_SYSTEM_TX_SENDER,
    )
}

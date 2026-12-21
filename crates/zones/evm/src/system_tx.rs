//! System transactions for zone blocks.

use alloy_consensus::{SignableTransaction as _, TxLegacy};
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use reth_primitives_traits::Recovered;
use tempo_contracts::zones::{
    DecryptionData, DepositType, EnabledToken, IZoneInbox, QueuedDeposit, SymmetricOpening,
};
use tempo_primitives::{
    TempoHeader, TempoTxEnvelope,
    transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
};
use tracing::error;
use zone_primitives::constants::ZONE_INBOX_ADDRESS;

/// Builds the system `advanceTempo` transaction that opens a zone block, importing `header` with
/// its deposits, their decryptions, the TIP-1196 symmetric openings and the tokens it enables, as
/// the sequencer's payload builder does.
///
/// TIP-1196: a queue holding symmetric deposits needs one opening per entry, in deposit order,
/// which only the T15 overload carries. Entries the sequencer did not open stay unopened and are
/// bounced to their refund recipients.
pub fn advance_tempo_tx(
    header: &TempoHeader,
    deposits: Vec<QueuedDeposit>,
    decryptions: Vec<DecryptionData>,
    symmetric_openings: Vec<SymmetricOpening>,
    enabled_tokens: Vec<EnabledToken>,
    chain_id: u64,
) -> Recovered<TempoTxEnvelope> {
    let symmetric_count = deposits
        .iter()
        .filter(|deposit| deposit.depositType == DepositType::SymmetricDeposit)
        .count();
    if symmetric_count == 0 {
        return system_tx(
            chain_id,
            ZONE_INBOX_ADDRESS,
            IZoneInbox::advanceTempo_0Call {
                header: alloy_rlp::encode(header).into(),
                deposits,
                decryptions,
                enabledTokens: enabled_tokens,
            },
        );
    }

    let symmetric_openings = if symmetric_openings.len() == symmetric_count {
        symmetric_openings
    } else {
        error!(
            target: "payload_builder",
            symmetric_count,
            openings = symmetric_openings.len(),
            "Symmetric opening count does not match the queue; bouncing every symmetric deposit"
        );
        vec![SymmetricOpening::default(); symmetric_count]
    };
    system_tx(
        chain_id,
        ZONE_INBOX_ADDRESS,
        IZoneInbox::advanceTempo_1Call {
            header: alloy_rlp::encode(header).into(),
            deposits,
            decryptions,
            symmetricOpenings: symmetric_openings,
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

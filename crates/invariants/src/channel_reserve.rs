//! TIP-1166 channel reserve invariants: a channel's opening commitment, recorded at open in its
//! packed state, is fixed for its lifetime and binds its top-ups and vouchers.

use std::fmt;

use alloy_primitives::{Address, B256, Bytes, Log, U256};
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{check, ensure};
use tempo_contracts::{
    precompiles::{
        ITIP20ChannelReserve::{
            ChannelDescriptor, ChannelOpened, OpeningCommitmentRecorded, Settled, closeCall,
            openCall, settleCall, topUpCall,
        },
        TIP20_CHANNEL_RESERVE_ADDRESS,
    },
    zones::ZoneDepositAddress,
};
use tempo_precompiles::{
    storage::{Mapping, StorageKey},
    tip20_channel_reserve::slots,
};
use tempo_primitives::transaction::TempoSignature;

use crate::{
    Check, TempoHardfork, Verdict,
    model::{Reader, Scope},
    storage::{Changed, Diff},
};

/// The bit of a packed channel state that records whether the salt is the signer's opening
/// commitment: the low bit of byte 29.
const COMMITMENT_FLAG: usize = 232;
/// The first bit of a packed channel state's flags, a byte each.
const FLAGS: usize = 224;
/// A 96-bit field's mask.
const U96_MASK: U256 = U256::from_limbs([u64::MAX, u32::MAX as u64, 0, 0]);

/// A packed channel state word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State(pub U256);

impl State {
    /// Whether the word holds a channel: its deposit is nonzero.
    pub fn exists(self) -> bool {
        !((self.0 >> 96usize) & U96_MASK).is_zero()
    }

    /// The amount settled to the payee.
    pub fn settled(self) -> u128 {
        (self.0 & U96_MASK).to()
    }

    /// Whether the descriptor's salt is the signer's opening commitment.
    pub fn committed(self) -> bool {
        self.0.bit(COMMITMENT_FLAG)
    }
}

/// What a step did to the reserve's channels.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Channels {
    /// Whether the step ran at T15 or later, when opens record commitments.
    pub t15: bool,
    /// Each channel state word the step changed.
    pub states: Vec<StateWrite>,
    /// Each committed `open`.
    pub opened: Vec<Opened>,
    /// Each committed nonzero `topUp` from T15, on a channel whose state is known.
    pub top_ups: Vec<TopUp>,
    /// Each voucher a committed `settle` or `close` checked from T15, on a channel opened with a
    /// commitment.
    pub vouchers: Vec<Voucher>,
}

impl Channels {
    fn is_empty(&self) -> bool {
        self.states.is_empty()
            && self.opened.is_empty()
            && self.top_ups.is_empty()
            && self.vouchers.is_empty()
    }
}

/// A channel state word the step changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateWrite {
    pub id: B256,
    pub before: State,
    pub after: State,
}

impl fmt::Display for StateWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "channel {}: {:#x} -> {:#x}",
            self.id, self.before.0, self.after.0
        )
    }
}

/// A committed `open`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub id: B256,
    /// The payee the call named.
    pub payee: Address,
    pub salt: B256,
    /// The voucher signer: the authorized signer, or the payer.
    pub signer: Address,
    /// The state's commitment flag after the step, `None` if the step also closed the channel.
    pub committed: Option<bool>,
    /// The signer and commitment of each `OpeningCommitmentRecorded` the open emitted for the
    /// channel.
    pub recorded: Vec<(Address, B256)>,
    /// The signer's configuration commitment, `None` before T15 or when the step changed it.
    pub commitment: Option<B256>,
    /// Whether the open emitted `ChannelOpened` for the channel.
    pub announced: bool,
    /// Whether the open returned the channel's ID; when it did not, `id` is the one its
    /// `ChannelOpened` named.
    pub returned: bool,
}

impl fmt::Display for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "open of channel {} (signer {}, salt {})",
            self.id, self.signer, self.salt
        )
    }
}

/// A committed nonzero `topUp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopUp {
    pub id: B256,
    pub signer: Address,
    /// The salt if the channel was opened with a commitment, else zero.
    pub opening: B256,
    /// The signer's configuration commitment, `None` when the step changed it.
    pub current: Option<B256>,
}

impl fmt::Display for TopUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "topUp of channel {} (signer {})", self.id, self.signer)
    }
}

/// A voucher a committed call accepted on a channel opened with a commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Voucher {
    pub id: B256,
    pub method: &'static str,
    pub signature: Bytes,
}

impl fmt::Display for Voucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on channel {}", self.method, self.id)
    }
}

pub const CHECKS: &[Check<Channels>] = &[
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1166.md#invariants>
    check! {
        id: "TEMPO-CR-COMMITMENT-FIXED",
        doc: "A channel's opening-commitment flag never changes while the channel exists.",
        tip: "TIP-1166",
        covers: ["TIP-1166-1"],
        over: |m: &Channels| m.states.iter().filter(|w| w.before.exists() && w.after.exists()),
        judge: |_, write| ensure!(
            write.before.committed() == write.after.committed(),
            "{write} changed its opening-commitment flag"
        ),
    },
    check! {
        id: "TEMPO-CR-STATE-BITS",
        doc: "A packed channel state's two flags are each 0 or 1 and its bits 240..255 are zero.",
        tip: "TIP-1166",
        covers: ["TIP-1166-7"],
        over: |m: &Channels| m.states.iter(),
        judge: |_, write| ensure!(
            (write.after.0 >> FLAGS & !U256::from(0x0101)).is_zero(),
            "{write} sets bits past its fields"
        ),
    },
    check! {
        id: "TEMPO-CR-OPEN-COMMITMENT",
        doc: "From T15 an open records the signer's nonzero configuration commitment, which its salt equals, in the channel's flag and an OpeningCommitmentRecorded event; before T15 it records none.",
        tip: "TIP-1166",
        covers: ["TIP-1166-3"],
        over: |m: &Channels| m.opened.iter(),
        judge: |m, open| {
            if !open.returned {
                return Some(Verdict::Broken(format!("{open} returned no channel ID")));
            }
            if !open.announced {
                return Some(Verdict::Broken(format!("{open} emitted no ChannelOpened")));
            }
            let recorded = !open.recorded.is_empty();
            if open.committed.is_some_and(|committed| committed != recorded) {
                return Some(Verdict::Broken(format!(
                    "{open} set the flag to {:?} with {} OpeningCommitmentRecorded events",
                    open.committed,
                    open.recorded.len()
                )));
            }
            if !m.t15 {
                return ensure!(!recorded, "{open} recorded a commitment before T15");
            }
            let well_formed = open.recorded.len() <= 1
                && open.recorded.iter().all(|&(signer, commitment)| {
                    signer == open.signer && commitment == open.salt && !commitment.is_zero()
                });
            if !well_formed {
                return Some(Verdict::Broken(format!("{open} recorded {:?}", open.recorded)));
            }
            // Unknown, such as when the same transaction changed the signer's commitment.
            let commitment = open.commitment?;
            ensure!(
                recorded == !commitment.is_zero() && (!recorded || open.salt == commitment),
                "{open} recorded {:?} with salt {} while the signer's commitment is {commitment}",
                open.recorded,
                open.salt
            )
        },
    },
    // A deposit address can never submit vouchers, and TIP-20 refuses it as a payout recipient
    // from T15, so a channel paying one could only lock its deposit until the payer withdraws.
    // <https://github.com/tempoxyz/tempo/blob/7587e586b0bd22341b9ef7b1409e34cca6d210d3/crates/precompiles/src/tip20_channel_reserve/mod.rs#L173-L181>
    check! {
        id: "TEMPO-CR-OPEN-PAYEE",
        doc: "From T15 no committed open names a zone deposit address as its payee.",
        tip: "TIP-1094",
        since: TempoHardfork::T15,
        over: |m: &Channels| m.opened.iter(),
        judge: |_, open| ensure!(
            !ZoneDepositAddress::is_reserved(&open.payee),
            "{open} committed with deposit-address payee {}",
            open.payee
        ),
    },
    check! {
        id: "TEMPO-CR-TOPUP-COMMITMENT",
        doc: "From T15 a nonzero topUp succeeds only while the signer's configuration commitment equals the channel's opening commitment, or both are zero.",
        tip: "TIP-1166",
        covers: ["TIP-1166-4"],
        since: TempoHardfork::T15,
        over: |m: &Channels| m.top_ups.iter(),
        judge: |_, top_up| {
            let current = top_up.current?;
            ensure!(
                current == top_up.opening,
                "{top_up} succeeded with commitment {current}, opened with {}",
                top_up.opening
            )
        },
    },
    check! {
        id: "TEMPO-CR-COMMITTED-VOUCHERS",
        doc: "From T15 a channel opened with a configuration commitment accepts only configurable account (0x05) vouchers.",
        tip: "TIP-1166",
        covers: ["TIP-1166-5"],
        since: TempoHardfork::T15,
        over: |m: &Channels| m.vouchers.iter(),
        judge: |_, voucher| ensure!(
            matches!(
                TempoSignature::from_bytes(&voucher.signature),
                Ok(TempoSignature::ConfigurableAccount(_))
            ),
            "{voucher} accepted a voucher that is not a configurable account signature"
        ),
    },
];

/// Reads and checks the channels a step touched, when the chain runs the reserve.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    if !reader.is_precompile(&TIP20_CHANNEL_RESERVE_ADDRESS) {
        return;
    }
    let channels = Channels::read(reader, diff, scope.chain_id);
    if !channels.is_empty() {
        reader.run(CHECKS, &channels);
    }
}

impl Channels {
    fn read<R: Reader>(reader: &mut R, diff: &Diff, chain_id: u64) -> Self {
        let t15 = reader.spec().is_t15();
        let states =
            Mapping::<B256, U256>::new(slots::CHANNEL_STATES, TIP20_CHANNEL_RESERVE_ADDRESS)
                .changed(diff)
                .into_iter()
                .filter_map(|(id, slot)| {
                    let change = slot.changed(diff)?;
                    Some(StateWrite {
                        id,
                        before: State(change.before),
                        after: State(change.after),
                    })
                })
                .collect();
        let mut channels = Self {
            t15,
            states,
            ..Default::default()
        };
        // The settled amount of each channel as the step's calls left it.
        let mut settled: Vec<(B256, u128)> = Vec::new();
        // The commitment flag of each channel the step's calls opened, which a channel the same
        // step closes leaves in no state word.
        let mut opened_flags: Vec<(B256, bool)> = Vec::new();

        let frames = diff
            .calls_to(TIP20_CHANNEL_RESERVE_ADDRESS)
            .filter(|frame| frame.committed);
        for frame in frames {
            let logs = diff.logs_of(frame);
            let Some(&selector) = frame.input.first_chunk::<4>() else {
                continue;
            };
            match selector {
                openCall::SELECTOR => {
                    // The salt, signer and channel come from the call and its return value, so an
                    // event misreporting or missing them breaks the check instead of feeding it. A
                    // committed open whose return data does not decode is judged on the channel
                    // its `ChannelOpened` names, and breaks the check for returning none.
                    let Some(call) = frame.decode::<openCall>() else {
                        continue;
                    };
                    let returned = frame.outcome.returns::<openCall>();
                    let Some(id) = returned.or_else(|| {
                        events::<ChannelOpened>(logs)
                            .next()
                            .map(|opened| opened.channelId)
                    }) else {
                        continue;
                    };
                    let returned = returned.is_some();
                    let announced =
                        events::<ChannelOpened>(logs).any(|opened| opened.channelId == id);
                    let signer = if call.authorizedSigner.is_zero() {
                        frame.caller
                    } else {
                        call.authorizedSigner
                    };
                    let committed = state(reader, diff, id)
                        .map(|(_, after)| after)
                        .filter(|after| after.exists())
                        .map(State::committed);
                    let recorded: Vec<(Address, B256)> = events::<OpeningCommitmentRecorded>(logs)
                        .filter(|recorded| recorded.channelId == id)
                        .map(|recorded| (recorded.signer, recorded.commitment))
                        .collect();
                    set_flag(&mut opened_flags, id, !recorded.is_empty());
                    channels.opened.push(Opened {
                        id,
                        payee: call.payee,
                        salt: call.salt,
                        signer,
                        committed,
                        recorded,
                        commitment: if t15 {
                            commitment(reader, signer)
                        } else {
                            None
                        },
                        announced,
                        returned,
                    });
                }
                topUpCall::SELECTOR if t15 => {
                    let Some(call) = frame.decode::<topUpCall>() else {
                        continue;
                    };
                    if call.additionalDeposit.is_zero() {
                        continue;
                    }
                    let id = call.descriptor.id(chain_id);
                    let Some(flag) = flag(reader, diff, &opened_flags, id) else {
                        continue;
                    };
                    let signer = signer_of(&call.descriptor);
                    channels.top_ups.push(TopUp {
                        id,
                        signer,
                        opening: if flag {
                            call.descriptor.salt
                        } else {
                            B256::ZERO
                        },
                        current: commitment(reader, signer),
                    });
                }
                settleCall::SELECTOR if t15 => {
                    let Some(call) = frame.decode::<settleCall>() else {
                        continue;
                    };
                    let id = call.descriptor.id(chain_id);
                    if let Some(new) = events::<Settled>(logs).find(|s| s.channelId == id) {
                        set_settled(&mut settled, id, new.newSettled.to());
                    }
                    if flag(reader, diff, &opened_flags, id) == Some(true) {
                        channels.vouchers.push(Voucher {
                            id,
                            method: "settle",
                            signature: call.signature,
                        });
                    }
                }
                closeCall::SELECTOR if t15 => {
                    let Some(call) = frame.decode::<closeCall>() else {
                        continue;
                    };
                    let id = call.descriptor.id(chain_id);
                    let Some(words) = state(reader, diff, id) else {
                        continue;
                    };
                    // A channel this step opened starts with nothing settled.
                    let before = settled
                        .iter()
                        .find(|(channel, _)| *channel == id)
                        .map(|&(_, amount)| amount)
                        .or_else(|| {
                            opened_flags
                                .iter()
                                .any(|(channel, _)| *channel == id)
                                .then_some(0)
                        })
                        .unwrap_or_else(|| words.0.settled());
                    let capture: u128 = call.captureAmount.to();
                    // A close checks a voucher only when it captures more than was settled.
                    if capture > before && flag(reader, diff, &opened_flags, id) == Some(true) {
                        channels.vouchers.push(Voucher {
                            id,
                            method: "close",
                            signature: call.signature,
                        });
                    }
                    set_settled(&mut settled, id, capture);
                }
                _ => {}
            }
        }
        channels
    }
}

/// A channel's state word before and after the step, `None` when the state lacks it.
fn state<R: Reader>(reader: &mut R, diff: &Diff, id: B256) -> Option<(State, State)> {
    let slot = id.mapping_slot(slots::CHANNEL_STATES);
    let after = reader.sload(TIP20_CHANNEL_RESERVE_ADDRESS, slot)?;
    let before = diff
        .word_before(TIP20_CHANNEL_RESERVE_ADDRESS, slot)
        .unwrap_or(after);
    Some((State(before), State(after)))
}

/// The commitment flag of channel `id`: as the step's own open recorded it, else as its state
/// word shows.
fn flag<R: Reader>(reader: &mut R, diff: &Diff, opened: &[(B256, bool)], id: B256) -> Option<bool> {
    match opened.iter().rev().find(|(channel, _)| *channel == id) {
        Some(&(_, flag)) => Some(flag),
        None => state(reader, diff, id).and_then(committed),
    }
}

fn set_flag(opened: &mut Vec<(B256, bool)>, id: B256, flag: bool) {
    match opened.iter_mut().find(|(channel, _)| *channel == id) {
        Some((_, current)) => *current = flag,
        None => opened.push((id, flag)),
    }
}

/// The commitment flag of a channel that exists after or before the step.
fn committed((before, after): (State, State)) -> Option<bool> {
    [after, before]
        .into_iter()
        .find(|state| state.exists())
        .map(State::committed)
}

/// An account's configuration commitment, `None` when the step changed it or the state lacks it.
fn commitment<R: Reader>(reader: &mut R, account: Address) -> Option<B256> {
    let leaf = reader.leaf(account)?;
    (leaf.before.commitment == leaf.after.commitment).then_some(leaf.after.commitment)
}

/// The address that signs a channel's vouchers.
fn signer_of(descriptor: &ChannelDescriptor) -> Address {
    if descriptor.authorizedSigner.is_zero() {
        descriptor.payer
    } else {
        descriptor.authorizedSigner
    }
}

fn set_settled(settled: &mut Vec<(B256, u128)>, id: B256, amount: u128) {
    match settled.iter_mut().find(|(channel, _)| *channel == id) {
        Some((_, current)) => *current = amount,
        None => settled.push((id, amount)),
    }
}

/// The reserve's `E` events among `logs`.
fn events<E: SolEvent>(logs: &[Log]) -> impl Iterator<Item = E> + '_ {
    logs.iter()
        .filter(|log| log.address == TIP20_CHANNEL_RESERVE_ADDRESS)
        .filter_map(|log| E::decode_log_data(&log.data).ok())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use invariants_core::Report;

    use super::*;

    const ID: B256 = B256::repeat_byte(0x11);
    const SALT: B256 = B256::repeat_byte(0x22);
    const SIGNER: Address = Address::repeat_byte(0x33);

    /// A state word with a deposit of 10, settled 4, and the commitment flag `committed`.
    fn word(committed: bool) -> State {
        let mut word = (U256::from(10) << 96usize) | U256::from(4);
        if committed {
            word |= U256::from(1) << COMMITMENT_FLAG;
        }
        State(word)
    }

    fn broken(m: &Channels, spec: TempoHardfork) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, m, Some(&spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn opened(committed: bool) -> Channels {
        Channels {
            t15: true,
            states: vec![StateWrite {
                id: ID,
                before: State(U256::ZERO),
                after: word(committed),
            }],
            opened: vec![Opened {
                id: ID,
                payee: Address::repeat_byte(0x44),
                salt: SALT,
                signer: SIGNER,
                committed: Some(committed),
                recorded: if committed {
                    vec![(SIGNER, SALT)]
                } else {
                    vec![]
                },
                commitment: Some(if committed { SALT } else { B256::ZERO }),
                announced: true,
                returned: true,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn a_word_decodes_its_fields() {
        assert!(word(true).exists() && word(true).committed());
        assert_eq!(word(false).settled(), 4);
        assert!(!word(false).committed());
        assert!(!State(U256::from(4)).exists());
    }

    #[test]
    fn opens_that_record_the_signers_commitment_break_nothing() {
        assert_eq!(
            broken(&opened(true), TempoHardfork::T15),
            Vec::<String>::new()
        );
        assert_eq!(
            broken(&opened(false), TempoHardfork::T15),
            Vec::<String>::new()
        );
    }

    #[test]
    fn an_open_without_channel_opened_breaks_open_commitment() {
        let mut m = opened(true);
        m.opened[0].announced = false;
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-OPEN-COMMITMENT"]);
    }

    #[test]
    fn an_open_without_return_data_breaks_open_commitment() {
        let mut m = opened(true);
        m.opened[0].returned = false;
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-OPEN-COMMITMENT"]);
    }

    #[test]
    fn a_flag_that_changes_breaks_commitment_fixed() {
        let m = Channels {
            states: vec![StateWrite {
                id: ID,
                before: word(true),
                after: word(false),
            }],
            ..Default::default()
        };
        assert_eq!(
            broken(&m, TempoHardfork::T15),
            ["TEMPO-CR-COMMITMENT-FIXED"]
        );
    }

    #[test]
    fn a_bit_past_the_fields_breaks_state_bits() {
        let mut m = opened(false);
        m.states[0].after.0 |= U256::from(1) << 250usize;
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-STATE-BITS"]);
    }

    #[test]
    fn an_open_that_misrecords_the_commitment_breaks_open_commitment() {
        // The signer has a commitment the open did not record.
        let mut m = opened(false);
        m.opened[0].commitment = Some(SALT);
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-OPEN-COMMITMENT"]);

        // The flag is set without the event.
        let mut m = opened(true);
        m.opened[0].recorded.clear();
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-OPEN-COMMITMENT"]);

        // The recorded commitment is not the salt.
        let mut m = opened(true);
        m.opened[0].recorded = vec![(SIGNER, B256::repeat_byte(9))];
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-OPEN-COMMITMENT"]);

        // Before T15 no open records one.
        let mut m = opened(true);
        m.t15 = false;
        m.opened[0].commitment = None;
        assert_eq!(broken(&m, TempoHardfork::T14), ["TEMPO-CR-OPEN-COMMITMENT"]);
    }

    #[test]
    fn an_open_paying_a_deposit_address_breaks_open_payee_from_t15() {
        let mut m = opened(false);
        m.opened[0].payee = address!("0x00000001fcfcfcfcfcfcfcfcfc01aabbccddeeff");
        assert_eq!(broken(&m, TempoHardfork::T15), ["TEMPO-CR-OPEN-PAYEE"]);
        m.t15 = false;
        m.opened[0].commitment = None;
        assert_eq!(broken(&m, TempoHardfork::T14), Vec::<String>::new());
    }

    #[test]
    fn a_top_up_after_the_signer_reconfigured_breaks_topup_commitment() {
        let mut m = Channels {
            t15: true,
            top_ups: vec![TopUp {
                id: ID,
                signer: SIGNER,
                opening: SALT,
                current: Some(SALT),
            }],
            ..Default::default()
        };
        assert_eq!(broken(&m, TempoHardfork::T15), Vec::<String>::new());
        m.top_ups[0].current = Some(B256::repeat_byte(9));
        assert_eq!(
            broken(&m, TempoHardfork::T15),
            ["TEMPO-CR-TOPUP-COMMITMENT"]
        );
        m.top_ups[0].current = None;
        assert_eq!(broken(&m, TempoHardfork::T15), Vec::<String>::new());
    }

    #[test]
    fn a_primitive_voucher_on_a_committed_channel_breaks_committed_vouchers() {
        let mut signature = vec![0u8; 65];
        signature[31] = 1;
        signature[63] = 1;
        signature[64] = 27;
        let m = Channels {
            t15: true,
            vouchers: vec![Voucher {
                id: ID,
                method: "settle",
                signature: signature.into(),
            }],
            ..Default::default()
        };
        assert_eq!(
            broken(&m, TempoHardfork::T15),
            ["TEMPO-CR-COMMITTED-VOUCHERS"]
        );
        assert_eq!(broken(&m, TempoHardfork::T14), Vec::<String>::new());
    }

    #[test]
    fn a_channel_opened_and_closed_in_one_step_keeps_its_commitment() {
        use std::collections::BTreeMap;

        use invariants_core::{CallKind, Effects, Frame, Outcome};

        use tempo_precompiles::storage::slot_keys::SlotKeys;

        use crate::{Ran, tip20::tests::MemReader};

        const CHAIN: u64 = 4217;
        let descriptor = ChannelDescriptor {
            payer: SIGNER,
            payee: Address::repeat_byte(0x44),
            operator: Address::ZERO,
            token: Address::repeat_byte(0x55),
            salt: SALT,
            authorizedSigner: Address::ZERO,
            expiringNonceHash: B256::ZERO,
        };
        let id = descriptor.id(CHAIN);
        let log = |data| Log {
            address: TIP20_CHANNEL_RESERVE_ADDRESS,
            data,
        };
        let opened = ChannelOpened {
            channelId: id,
            payer: SIGNER,
            payee: descriptor.payee,
            operator: Address::ZERO,
            token: descriptor.token,
            authorizedSigner: Address::ZERO,
            salt: SALT,
            expiringNonceHash: B256::ZERO,
            deposit: alloy_primitives::aliases::U96::from(10),
        };
        let recorded = OpeningCommitmentRecorded {
            channelId: id,
            signer: SIGNER,
            commitment: SALT,
        };
        let mut signature = vec![0u8; 65];
        signature[64] = 27;
        let frame = |input: Vec<u8>, output: Vec<u8>, logs| Frame {
            parent: None,
            kind: CallKind::Call,
            caller: SIGNER,
            target: TIP20_CHANNEL_RESERVE_ADDRESS,
            input: input.into(),
            value: U256::ZERO,
            committed: true,
            outcome: Outcome::Return(output.into()),
            logs,
        };
        let open = openCall {
            payee: descriptor.payee,
            operator: Address::ZERO,
            token: descriptor.token,
            deposit: alloy_primitives::aliases::U96::from(10),
            salt: SALT,
            authorizedSigner: Address::ZERO,
        };
        let close = closeCall {
            descriptor,
            cumulativeAmount: alloy_primitives::aliases::U96::from(5),
            captureAmount: alloy_primitives::aliases::U96::from(5),
            signature: signature.into(),
        };
        let effects = Effects {
            changes: Vec::new(),
            logs: vec![
                log(opened.encode_log_data()),
                log(recorded.encode_log_data()),
            ],
            calls: Some(vec![
                frame(open.abi_encode(), id.to_vec(), 0..2),
                frame(close.abi_encode(), Vec::new(), 2..2),
            ]),
            ran: Ran::PreBlock,
        };
        let diff = Diff::new(effects, &SlotKeys::default(), |_| true);
        let mut reader = MemReader {
            storage: BTreeMap::new(),
            report: Report::default(),
            spec: TempoHardfork::T15,
            is_zone: false,
        };
        let channels = Channels::read(&mut reader, &diff, CHAIN);
        assert_eq!(channels.opened.len(), 1);
        assert_eq!(channels.opened[0].committed, None);
        assert_eq!(channels.vouchers.len(), 1, "the close's voucher is judged");
        assert_eq!(
            broken(&channels, TempoHardfork::T15),
            ["TEMPO-CR-COMMITTED-VOUCHERS"]
        );
    }
}

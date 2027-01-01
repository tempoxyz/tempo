//! Frame format and rules of `tempo/2`.
//!
//! A node sends a finalization certificate only to a peer that asked for it.
//! Peers that did not ask learn the round from an announcement and decide
//! whether to ask. A follower therefore receives about one certificate per
//! round however many peers it has.
//!
//! # Frames
//!
//! A frame is a message ID of one byte followed by the body of the message.
//!
//! | ID     | Message                   | Body                                  | Largest frame        |
//! |--------|---------------------------|---------------------------------------|----------------------|
//! | `0x00` | [`Message::Announce`]     | round                                 | 32 bytes             |
//! | `0x01` | [`Message::Finalization`] | scheme of one byte, then finalization | set by the scheme    |
//! | `0x02` | [`Message::Get`]          | round                                 | 32 bytes             |
//! | `0x03` | [`Message::Graft`]        | empty                                 | 1 byte               |
//! | `0x04` | [`Message::Prune`]        | empty                                 | 1 byte               |
//! | `0x05` | [`Message::Choke`]        | empty                                 | 1 byte               |
//!
//! A round is its epoch followed by its view, each a variable-length integer
//! of at most 10 bytes.
//!
//! A finalization is a Simplex finalization in the layout of its scheme. Every
//! layout starts with the round. The scheme byte is the value of a
//! [`Scheme`], and sets the largest frame:
//!
//! | Scheme | Certificate                     | Largest frame |
//! |--------|---------------------------------|---------------|
//! | `0x00` | [`Scheme::Bls12381Threshold`] | 1 KiB         |
//! | `0x01` | [`Scheme::MlDsa65`]           | 256 KiB       |
//!
//! A frame that is too large, has an unknown message ID or scheme, or does not
//! decode exactly is malformed.
//!
//! # Who sends what
//!
//! Each side of a connection can be a pusher, a puller, or both. The rules
//! below rely on messages arriving in the order they were sent, and on none
//! being lost: a node that cannot deliver a message closes the connection.
//!
//! - A pusher sends `Announce` for a round it holds to a peer it does not
//!   push to.
//! - A puller sends `Graft` to ask for every new certificate, starting with
//!   the pusher's latest. The pusher accepts by sending certificates, or
//!   refuses with `Choke`.
//! - A puller sends `Prune` to end a graft. The pusher confirms with `Choke`.
//!   A pusher may also end a graft on its own, with `Choke`.
//! - A puller that is not grafted sends `Get` to ask for one certificate, and
//!   no other `Get` until that one is answered. The pusher answers each `Get`
//!   with one `Finalization` or one `Choke`.
//! - A pusher sends `Finalization` only as the answer to a `Get` or while a
//!   graft is in force. A puller that receives one it did not ask for closes
//!   the connection.
//!
//! A node that does not follow certificates from its peers, as a validator
//! does not, is only ever a pusher. It accepts frames of at most
//! [`MAX_CONTROL_FRAME_BYTES`], which is every message but `Finalization`.
//!
//! How many peers a node pushes to, when a puller grafts, asks or prunes, and
//! how long it waits for an answer are choices of the gossip actor in the
//! consensus crate, not part of the format.

use alloy_primitives::{
    Bytes,
    bytes::{BufMut as _, BytesMut},
};
use commonware_codec::{DecodeExt as _, Encode as _, EncodeSize as _, ReadExt as _, Write as _};
use commonware_consensus::{simplex::types::Finalization, types::Round};
use commonware_cryptography::{Digest, certificate};
use reth_ethereum::network::eth_wire::{Capability, protocol::Protocol};

/// Name used during the `RLPx` handshake.
///
/// `tempo/1` announces the same name, and two peers use the highest version
/// both announce.
const NAME: &str = "tempo";

/// Protocol version.
///
/// Peers negotiate only the name and version. Change the version if a frame
/// layout changes. A new certificate layout takes a new [`Scheme`] instead.
const VERSION: usize = 2;

/// Number of message IDs the version reserves.
pub(super) const MESSAGE_COUNT: u8 = 6;

/// Transport metric labels indexed by message ID.
pub(super) const MESSAGE_NAMES: [&str; MESSAGE_COUNT as usize] =
    ["announce", "finalization", "get", "graft", "prune", "choke"];

/// Message ID of [`Message::Announce`].
pub(super) const ANNOUNCE: u8 = 0x00;
/// Message ID of [`Message::Finalization`].
pub(super) const FINALIZATION: u8 = 0x01;
/// Message ID of [`Message::Get`].
const GET: u8 = 0x02;
/// Message ID of [`Message::Graft`].
const GRAFT: u8 = 0x03;
/// Message ID of [`Message::Prune`].
const PRUNE: u8 = 0x04;
/// Message ID of [`Message::Choke`].
const CHOKE: u8 = 0x05;

/// Largest frame carrying a [`Scheme::Bls12381Threshold`] certificate.
///
/// These certificates are much smaller. This limit reduces the work a peer can
/// request before signature verification.
const MAX_BLS_FRAME_BYTES: usize = 1024;

/// Largest frame.
///
/// A [`Scheme::MlDsa65`] finalization carries one 3,309-byte signature per
/// signer, so this admits the quorum of a committee of 118 validators.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Largest frame other than [`Message::Finalization`].
///
/// A round encodes to at most 20 bytes after the message ID.
pub const MAX_CONTROL_FRAME_BYTES: usize = 32;

/// A message of `tempo/2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The sender holds a verified finalization for this round and its block.
    Announce(Round),
    /// A certificate. The receiver must have asked for it.
    Finalization(Certificate),
    /// Asks for the sender's latest certificate if it is newer than `after`.
    Get {
        /// The latest round the requester has verified.
        after: Round,
    },
    /// Asks the peer to send every new certificate.
    Graft,
    /// Asks the peer to stop sending certificates. The peer answers with
    /// [`Message::Choke`].
    Prune,
    /// The sender is not sending certificates to the peer. It refuses a
    /// [`Message::Graft`] or a [`Message::Get`], confirms a
    /// [`Message::Prune`], or ends an accepted graft.
    Choke,
}

/// The signature scheme of a certificate.
///
/// The value of a scheme is the byte that names it in a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Scheme {
    /// One BLS12-381 threshold signature for the whole committee.
    Bls12381Threshold = 0,
    /// One ML-DSA-65 signature per signer.
    ///
    /// The certificate layout is not final. A layout that differs from the
    /// one first deployed takes a new scheme value.
    MlDsa65 = 1,
}

impl Scheme {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Bls12381Threshold),
            1 => Some(Self::MlDsa65),
            _ => None,
        }
    }
}

/// A finalization certificate whose signatures have not been interpreted.
///
/// The transport and the gossip actor route certificates by round alone, so
/// they handle every scheme the same way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    scheme: Scheme,
    /// The encoded finalization. It starts with a round.
    finalization: Bytes,
}

impl Certificate {
    /// Wraps a finalization of the given scheme.
    pub fn new<S: certificate::Scheme, D: Digest>(
        scheme: Scheme,
        finalization: &Finalization<S, D>,
    ) -> Self {
        Self {
            scheme,
            finalization: finalization.encode().into(),
        }
    }

    /// Wraps an encoded finalization after checking that it starts with a
    /// round, as every Simplex finalization does.
    fn decode(scheme: Scheme, finalization: Bytes) -> Result<Self, FrameError> {
        Round::read(&mut commonware_codec::Copying(&finalization[..]))
            .map_err(FrameError::InvalidFinalization)?;
        Ok(Self {
            scheme,
            finalization,
        })
    }

    /// The scheme that verifies this certificate.
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The round this certificate claims to finalize, read from the start of
    /// the finalization.
    pub fn round(&self) -> Round {
        Round::read(&mut commonware_codec::Copying(&self.finalization[..]))
            .expect("a certificate is built only from a finalization that starts with a round")
    }

    /// The encoded finalization, in the layout of its scheme.
    pub const fn finalization(&self) -> &Bytes {
        &self.finalization
    }
}

/// An error found while decoding a frame.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The frame has no message ID.
    #[error("frame was empty")]
    Empty,
    /// The frame exceeds the limit for its message or certificate scheme.
    #[error("frame of {size} bytes exceeds the frame size limit")]
    Oversized {
        /// Size of the rejected frame.
        size: usize,
    },
    /// The protocol version does not define this message ID.
    #[error("unknown message id `{0:#04x}`")]
    UnknownMessage(u8),
    /// A `tempo/2` finalization ends before its scheme byte.
    #[error("finalization has no scheme")]
    MissingScheme,
    /// The protocol does not define this certificate scheme.
    #[error("unknown certificate scheme `{0:#04x}`")]
    UnknownScheme(u8),
    /// The payload does not start with a round.
    #[error("invalid finalization certificate")]
    InvalidFinalization(#[source] commonware_codec::Error),
    /// The payload of an announcement or request is not exactly one round.
    #[error("invalid round")]
    InvalidRound(#[source] commonware_codec::Error),
    /// A message without a payload is followed by more bytes.
    #[error("message has trailing bytes")]
    TrailingBytes,
}

/// Returns the capability announced during the handshake.
pub const fn capability() -> Capability {
    Capability::new_static(NAME, VERSION)
}

/// Returns the protocol announced during the handshake.
///
/// Both peers must reserve the same number of message IDs so later `RLPx`
/// message IDs stay aligned.
pub const fn protocol() -> Protocol {
    Protocol::new(capability(), MESSAGE_COUNT)
}

/// Encodes a message as a frame.
pub fn encode(message: &Message) -> Bytes {
    let mut frame = BytesMut::new();
    match message {
        Message::Announce(round) => {
            frame.reserve(1 + round.encode_size());
            frame.put_u8(ANNOUNCE);
            round.write(&mut frame);
        }
        Message::Finalization(certificate) => {
            frame.reserve(2 + certificate.finalization.len());
            frame.put_u8(FINALIZATION);
            frame.put_u8(certificate.scheme as u8);
            frame.put_slice(&certificate.finalization);
        }
        Message::Get { after } => {
            frame.reserve(1 + after.encode_size());
            frame.put_u8(GET);
            after.write(&mut frame);
        }
        Message::Graft => frame.put_u8(GRAFT),
        Message::Prune => frame.put_u8(PRUNE),
        Message::Choke => frame.put_u8(CHOKE),
    }
    frame.freeze().into()
}

/// Decodes a frame.
///
/// A certificate is checked only as far as its round and size. Its
/// signatures are for the consensus layer to judge.
pub fn decode(frame: &Bytes) -> Result<Message, FrameError> {
    let (&id, payload) = frame.split_first().ok_or(FrameError::Empty)?;
    match id {
        FINALIZATION => {
            let (&scheme, _) = payload.split_first().ok_or(FrameError::MissingScheme)?;
            let scheme = Scheme::from_byte(scheme).ok_or(FrameError::UnknownScheme(scheme))?;
            if frame.len() > max_frame_bytes(frame) {
                return Err(FrameError::Oversized { size: frame.len() });
            }
            Certificate::decode(scheme, frame.slice(2..)).map(Message::Finalization)
        }
        ANNOUNCE => decode_round(frame).map(Message::Announce),
        GET => decode_round(frame).map(|after| Message::Get { after }),
        GRAFT | PRUNE | CHOKE if !payload.is_empty() => Err(FrameError::TrailingBytes),
        GRAFT => Ok(Message::Graft),
        PRUNE => Ok(Message::Prune),
        CHOKE => Ok(Message::Choke),
        id => Err(FrameError::UnknownMessage(id)),
    }
}

/// Largest frame that can carry the message `frame` starts as.
///
/// Only an ML-DSA-65 certificate needs [`MAX_FRAME_BYTES`]. The transport
/// closes a connection that sends a longer frame than its message allows,
/// before the frame takes room that peers share.
pub(super) fn max_frame_bytes(frame: &[u8]) -> usize {
    match frame {
        [FINALIZATION, scheme, ..] if *scheme == Scheme::MlDsa65 as u8 => MAX_FRAME_BYTES,
        [FINALIZATION, ..] => MAX_BLS_FRAME_BYTES,
        _ => MAX_CONTROL_FRAME_BYTES,
    }
}

/// Decodes a frame whose payload is exactly one round.
fn decode_round(frame: &Bytes) -> Result<Round, FrameError> {
    if frame.len() > max_frame_bytes(frame) {
        return Err(FrameError::Oversized { size: frame.len() });
    }
    Round::decode(commonware_codec::Copying(&frame[1..])).map_err(FrameError::InvalidRound)
}

#[cfg(test)]
mod tests {
    use commonware_consensus::{
        simplex::{scheme::bls12381_threshold::vrf, types::Finalization},
        types::{Epoch, View},
    };
    use commonware_cryptography::{
        bls12381::primitives::variant::MinSig, ed25519::PublicKey, sha256,
    };
    use proptest::prelude::*;
    use test_case::test_case;

    use super::*;

    type TestFinalization = Finalization<vrf::Scheme<PublicKey, MinSig>, sha256::Digest>;

    /// A frame carrying a BLS threshold certificate for epoch 0, view 1. The
    /// finalization is the one in the golden frame of `tempo/1`.
    const GOLDEN_FINALIZATION: &[u8] = &alloy_primitives::hex!(
        "01000001000000000000000000000000000000000000000000000000000000000000000001893a6fba4f0630edd4f1f610258f9b3a1e1fbf9c1abefaea77a62bfd27b0dea1d448c4b4b992fa094bf96c8789b49cfa8565f0bc98152e274fd6d0e3b85955736432cdca1a52201ff244bf69a65b566ffbcf642a53a23e66b4d9bd6819dd95cc"
    );

    fn round(epoch: u64, view: u64) -> Round {
        Round::new(Epoch::new(epoch), View::new(view))
    }

    /// A certificate of `scheme` whose frame is exactly `frame_len` bytes.
    fn frame_of(scheme: Scheme, frame_len: usize) -> Bytes {
        let mut frame = vec![0u8; frame_len];
        frame[0] = FINALIZATION;
        frame[1] = scheme as u8;
        frame.into()
    }

    // Peers negotiate only the name and version, and count message IDs from
    // the number the version reserves.
    #[test]
    fn handshake_values_are_frozen() {
        assert_eq!(capability().name.as_ref(), "tempo");
        assert_eq!(capability().version, 2);
        assert_eq!(protocol(), Protocol::new(capability(), 6));
    }

    // Peers use the version to identify the frame layout. An incompatible
    // layout must use a new version.
    #[test_case(Message::Announce(round(1, 2)), &[0x00, 0x01, 0x02])]
    #[test_case(Message::Get { after: round(3, 300) }, &[0x02, 0x03, 0xac, 0x02])]
    #[test_case(Message::Graft, &[0x03])]
    #[test_case(Message::Prune, &[0x04])]
    #[test_case(Message::Choke, &[0x05])]
    fn frame_layout_is_frozen(message: Message, frame: &'static [u8]) {
        let frame = Bytes::from_static(frame);
        assert_eq!(encode(&message), frame);
        assert_eq!(decode(&frame).unwrap(), message);
    }

    #[test]
    fn finalization_layout_is_frozen() {
        let frame = Bytes::from_static(GOLDEN_FINALIZATION);
        let Message::Finalization(certificate) = decode(&frame).unwrap() else {
            panic!("golden frame is a finalization");
        };
        assert_eq!(certificate.scheme(), Scheme::Bls12381Threshold);
        assert_eq!(certificate.round(), round(0, 1));
        assert_eq!(
            certificate.finalization().as_ref(),
            &GOLDEN_FINALIZATION[2..]
        );

        let finalization =
            TestFinalization::decode(commonware_codec::Copying(&certificate.finalization()[..]))
                .unwrap();
        assert_eq!(
            Certificate::new(Scheme::Bls12381Threshold, &finalization),
            certificate
        );
        assert_eq!(encode(&Message::Finalization(certificate)), frame);
    }

    #[test_case(Scheme::Bls12381Threshold, MAX_BLS_FRAME_BYTES)]
    #[test_case(Scheme::MlDsa65, MAX_FRAME_BYTES)]
    fn finalization_size_is_limited_per_scheme(scheme: Scheme, limit: usize) {
        let Message::Finalization(certificate) = decode(&frame_of(scheme, limit)).unwrap() else {
            panic!("frame is a finalization");
        };
        assert_eq!(certificate.scheme(), scheme);
        assert_eq!(certificate.finalization().len(), limit - 2);

        assert!(matches!(
            decode(&frame_of(scheme, limit + 1)),
            Err(FrameError::Oversized { size }) if size == limit + 1
        ));
    }

    #[test_case(&[] => matches Err(FrameError::Empty) ; "empty")]
    #[test_case(&[0x06] => matches Err(FrameError::UnknownMessage(6)) ; "unknown message")]
    #[test_case(&[0x01] => matches Err(FrameError::MissingScheme) ; "finalization without scheme")]
    #[test_case(&[0x01, 0x02, 0x00, 0x01] => matches Err(FrameError::UnknownScheme(2)) ; "unknown scheme")]
    #[test_case(&[0x01, 0x00, 0x00] => matches Err(FrameError::InvalidFinalization(_)) ; "finalization with half a round")]
    #[test_case(&[0x00] => matches Err(FrameError::InvalidRound(_)) ; "announce without round")]
    #[test_case(&[0x00, 0x01, 0x02, 0x03] => matches Err(FrameError::InvalidRound(_)) ; "announce with trailing bytes")]
    #[test_case(&[0x02, 0x01] => matches Err(FrameError::InvalidRound(_)) ; "get with half a round")]
    #[test_case(&[0x03, 0x00] => matches Err(FrameError::TrailingBytes) ; "graft with payload")]
    #[test_case(&[0x04, 0x00] => matches Err(FrameError::TrailingBytes) ; "prune with payload")]
    #[test_case(&[0x05, 0x00] => matches Err(FrameError::TrailingBytes) ; "choke with payload")]
    fn malformed_frame_is_rejected(frame: &'static [u8]) -> Result<Message, FrameError> {
        decode(&Bytes::from_static(frame))
    }

    #[test]
    fn oversized_control_frame_is_rejected() {
        let mut frame = vec![0x80u8; MAX_CONTROL_FRAME_BYTES + 1];
        frame[0] = ANNOUNCE;
        assert!(matches!(
            decode(&frame.into()),
            Err(FrameError::Oversized { size }) if size == MAX_CONTROL_FRAME_BYTES + 1
        ));
    }

    fn any_round() -> impl Strategy<Value = Round> {
        (any::<u64>(), any::<u64>()).prop_map(|(epoch, view)| round(epoch, view))
    }

    fn any_message() -> impl Strategy<Value = Message> {
        prop_oneof![
            any_round().prop_map(Message::Announce),
            any_round().prop_map(|after| Message::Get { after }),
            Just(Message::Graft),
            Just(Message::Prune),
            Just(Message::Choke),
            (
                prop_oneof![Just(Scheme::Bls12381Threshold), Just(Scheme::MlDsa65)],
                any_round(),
                proptest::collection::vec(any::<u8>(), 0..512),
            )
                .prop_map(|(scheme, round, signatures)| {
                    let mut finalization = round.encode().to_vec();
                    finalization.extend(signatures);
                    Message::Finalization(Certificate {
                        scheme,
                        finalization: finalization.into(),
                    })
                }),
        ]
    }

    proptest! {
        #[test]
        fn messages_round_trip(message in any_message()) {
            prop_assert_eq!(decode(&encode(&message)).unwrap(), message);
        }

        // The round of a certificate is the one its finalization starts with.
        #[test]
        fn certificate_reports_the_round_it_starts_with(
            round in any_round(),
            signatures in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut frame = vec![FINALIZATION, Scheme::MlDsa65 as u8];
            frame.extend(round.encode());
            frame.extend(signatures);
            let Message::Finalization(certificate) = decode(&frame.into()).unwrap() else {
                panic!("frame is a finalization");
            };
            prop_assert_eq!(certificate.round(), round);
        }

        // An accepted frame has one encoding, so two frames that differ never
        // decode to the same message.
        #[test]
        fn accepted_frames_are_canonical(frame in proptest::collection::vec(any::<u8>(), 0..64)) {
            let frame = Bytes::from(frame);
            if let Ok(message) = decode(&frame) {
                prop_assert_eq!(encode(&message), frame);
            }
        }

        // The control messages fit the limit a validator applies to every
        // inbound frame.
        #[test]
        fn control_messages_fit_the_control_limit(message in any_message()) {
            if !matches!(message, Message::Finalization(_)) {
                prop_assert!(encode(&message).len() <= MAX_CONTROL_FRAME_BYTES);
            }
        }
    }
}

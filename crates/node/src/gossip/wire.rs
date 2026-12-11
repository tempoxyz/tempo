//! Frame formats for the `tempo` subprotocol.
//!
//! `tempo/1` has one message, `NewFinalization`, which every node pushes to every peer.
//!
//! `tempo/2` sends a full certificate only to a peer that asked for it. Peers
//! that did not ask receive an [`Message::Announce`] and decide whether to fetch.
//! Certificates name their signature scheme so that the same protocol carries
//! today's BLS threshold certificates and larger per-signer certificates.

use alloy_primitives::{
    Bytes,
    bytes::{BufMut as _, BytesMut},
};
use commonware_codec::{DecodeExt as _, Encode as _, EncodeSize as _, ReadExt as _, Write as _};
use commonware_consensus::{simplex::types::Finalization, types::Round};
use commonware_cryptography::{Digest, certificate};
use reth_ethereum::network::eth_wire::{Capability, protocol::Protocol};

/// Name used during the `RLPx` handshake.
const NAME: &str = "tempo";

/// Largest `tempo/1` frame and largest `tempo/2` frame carrying a
/// [`Scheme::Bls12381Threshold`] certificate.
///
/// These certificates are much smaller. This limit reduces the work a peer can
/// request before signature verification.
const MAX_BLS_FRAME_BYTES: usize = 1024;

/// Largest frame of any version and message.
///
/// A [`Scheme::MlDsa65`] finalization carries one 3,309-byte signature per
/// signer, so this admits the quorum of a committee of 118 validators.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Largest `tempo/2` frame other than [`Message::Finalization`].
///
/// A round encodes to at most 20 bytes after the message ID.
pub const MAX_CONTROL_FRAME_BYTES: usize = 32;

/// Message ID of `NewFinalization` in `tempo/1`.
const NEW_FINALIZATION: u8 = 0x00;

/// Message ID of [`Message::Announce`] in `tempo/2`.
pub(super) const ANNOUNCE: u8 = 0x00;
/// Message ID of [`Message::Finalization`] in `tempo/2`.
pub(super) const FINALIZATION: u8 = 0x01;
/// Message ID of [`Message::Get`] in `tempo/2`.
const GET: u8 = 0x02;
/// Message ID of [`Message::Graft`] in `tempo/2`.
const GRAFT: u8 = 0x03;
/// Message ID of [`Message::Prune`] in `tempo/2`.
const PRUNE: u8 = 0x04;
/// Message ID of [`Message::Choke`] in `tempo/2`.
pub(super) const CHOKE: u8 = 0x05;

/// A version of the protocol.
///
/// Peers negotiate only the name and version, and use the highest version
/// both announce. Add a version if a frame layout changes. A new certificate
/// layout takes a new [`Scheme`] instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// Every certificate is pushed to every peer.
    V1,
    /// Certificates are sent only to peers that asked for them.
    V2,
}

impl Version {
    /// Returns the capability announced during the handshake.
    pub const fn capability(self) -> Capability {
        match self {
            Self::V1 => Capability::new_static(NAME, 1),
            Self::V2 => Capability::new_static(NAME, 2),
        }
    }

    /// Returns the protocol announced during the handshake.
    ///
    /// Both peers must reserve the same number of message IDs so later `RLPx`
    /// message IDs stay aligned.
    pub const fn protocol(self) -> Protocol {
        match self {
            Self::V1 => Protocol::new(self.capability(), 1),
            Self::V2 => Protocol::new(self.capability(), 6),
        }
    }

    /// Largest frame a node accepts from a peer speaking this version.
    ///
    /// A node that does not ingest certificates still answers the requests of
    /// `tempo/2`, which all fit [`MAX_CONTROL_FRAME_BYTES`].
    pub const fn max_frame_bytes(self, ingest: bool) -> usize {
        match (self, ingest) {
            (Self::V1, _) => MAX_BLS_FRAME_BYTES,
            (Self::V2, true) => MAX_FRAME_BYTES,
            (Self::V2, false) => MAX_CONTROL_FRAME_BYTES,
        }
    }

    /// Encodes `message` as a frame of this version.
    ///
    /// Returns `None` if this version cannot carry the message. `tempo/1`
    /// carries only [`Scheme::Bls12381Threshold`] certificates.
    pub fn encode(self, message: &Message) -> Option<Bytes> {
        let mut frame = BytesMut::new();
        match (self, message) {
            (Self::V1, Message::Finalization(certificate)) => {
                if certificate.scheme != Scheme::Bls12381Threshold {
                    return None;
                }
                frame.reserve(1 + certificate.finalization.len());
                frame.put_u8(NEW_FINALIZATION);
                frame.put_slice(&certificate.finalization);
            }
            (Self::V1, _) => return None,
            (Self::V2, Message::Announce(round)) => {
                frame.reserve(1 + round.encode_size());
                frame.put_u8(ANNOUNCE);
                round.write(&mut frame);
            }
            (Self::V2, Message::Finalization(certificate)) => {
                frame.reserve(2 + certificate.finalization.len());
                frame.put_u8(FINALIZATION);
                frame.put_u8(certificate.scheme as u8);
                frame.put_slice(&certificate.finalization);
            }
            (Self::V2, Message::Get { after }) => {
                frame.reserve(1 + after.encode_size());
                frame.put_u8(GET);
                after.write(&mut frame);
            }
            (Self::V2, Message::Graft) => frame.put_u8(GRAFT),
            (Self::V2, Message::Prune) => frame.put_u8(PRUNE),
            (Self::V2, Message::Choke) => frame.put_u8(CHOKE),
        }
        Some(frame.freeze().into())
    }

    /// Decodes a frame of this version.
    ///
    /// A certificate is checked only as far as its round and size. Its
    /// signatures are for the consensus layer to judge.
    pub fn decode(self, frame: &Bytes) -> Result<Message, FrameError> {
        let (&id, payload) = frame.split_first().ok_or(FrameError::Empty)?;
        match (self, id) {
            (Self::V1, NEW_FINALIZATION) => {
                Certificate::decode(Scheme::Bls12381Threshold, frame.slice(1..), frame.len())
                    .map(Message::Finalization)
            }
            (Self::V2, FINALIZATION) => {
                let (&scheme, _) = payload.split_first().ok_or(FrameError::MissingScheme)?;
                let scheme = Scheme::from_byte(scheme).ok_or(FrameError::UnknownScheme(scheme))?;
                Certificate::decode(scheme, frame.slice(2..), frame.len())
                    .map(Message::Finalization)
            }
            (Self::V2, ANNOUNCE) => decode_round(frame).map(Message::Announce),
            (Self::V2, GET) => decode_round(frame).map(|after| Message::Get { after }),
            (Self::V2, GRAFT | PRUNE | CHOKE) if !payload.is_empty() => {
                Err(FrameError::TrailingBytes)
            }
            (Self::V2, GRAFT) => Ok(Message::Graft),
            (Self::V2, PRUNE) => Ok(Message::Prune),
            (Self::V2, CHOKE) => Ok(Message::Choke),
            (_, id) => Err(FrameError::UnknownMessage(id)),
        }
    }
}

/// The signature scheme of a certificate carried by `tempo/2`.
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

    /// Largest frame that may carry a certificate of this scheme.
    const fn max_frame_bytes(self) -> usize {
        match self {
            Self::Bls12381Threshold => MAX_BLS_FRAME_BYTES,
            Self::MlDsa65 => MAX_FRAME_BYTES,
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
    round: Round,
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
            round: finalization.proposal.round,
            finalization: finalization.encode().into(),
        }
    }

    /// Reads the round that every Simplex finalization starts with.
    fn decode(scheme: Scheme, finalization: Bytes, frame_len: usize) -> Result<Self, FrameError> {
        if frame_len > scheme.max_frame_bytes() {
            return Err(FrameError::Oversized { size: frame_len });
        }
        let round = Round::read(&mut commonware_codec::Copying(&finalization[..]))
            .map_err(FrameError::InvalidFinalization)?;
        Ok(Self {
            scheme,
            round,
            finalization,
        })
    }

    /// The scheme that verifies this certificate.
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The round this certificate claims to finalize.
    pub const fn round(&self) -> Round {
        self.round
    }

    /// The encoded finalization, in the layout of its scheme.
    pub const fn finalization(&self) -> &Bytes {
        &self.finalization
    }
}

/// A message of the protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The sender holds a verified finalization for this round and its block.
    Announce(Round),
    /// A certificate. In `tempo/2` the receiver must have asked for it.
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

/// Decodes a frame whose payload is exactly one round.
fn decode_round(frame: &Bytes) -> Result<Round, FrameError> {
    if frame.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(FrameError::Oversized { size: frame.len() });
    }
    Round::decode(commonware_codec::Copying(&frame[1..])).map_err(FrameError::InvalidRound)
}

#[cfg(test)]
mod tests {
    use commonware_consensus::{
        simplex::scheme::bls12381_threshold::vrf,
        types::{Epoch, View},
    };
    use commonware_cryptography::{
        bls12381::primitives::variant::MinSig, ed25519::PublicKey, sha256,
    };
    use proptest::prelude::*;
    use test_case::test_case;

    use super::*;

    type TestFinalization = Finalization<vrf::Scheme<PublicKey, MinSig>, sha256::Digest>;

    /// A `tempo/1` frame carrying a BLS threshold certificate for epoch 0, view 1.
    const GOLDEN_V1: &[u8] = &alloy_primitives::hex!(
        "000001000000000000000000000000000000000000000000000000000000000000000001893a6fba4f0630edd4f1f610258f9b3a1e1fbf9c1abefaea77a62bfd27b0dea1d448c4b4b992fa094bf96c8789b49cfa8565f0bc98152e274fd6d0e3b85955736432cdca1a52201ff244bf69a65b566ffbcf642a53a23e66b4d9bd6819dd95cc"
    );

    /// The same certificate in a `tempo/2` frame.
    const GOLDEN_V2: &[u8] = &alloy_primitives::hex!(
        "01000001000000000000000000000000000000000000000000000000000000000000000001893a6fba4f0630edd4f1f610258f9b3a1e1fbf9c1abefaea77a62bfd27b0dea1d448c4b4b992fa094bf96c8789b49cfa8565f0bc98152e274fd6d0e3b85955736432cdca1a52201ff244bf69a65b566ffbcf642a53a23e66b4d9bd6819dd95cc"
    );

    fn round(epoch: u64, view: u64) -> Round {
        Round::new(Epoch::new(epoch), View::new(view))
    }

    fn golden_certificate() -> Certificate {
        let Message::Finalization(certificate) =
            Version::V1.decode(&Bytes::from_static(GOLDEN_V1)).unwrap()
        else {
            panic!("golden frame is a finalization");
        };
        certificate
    }

    /// A certificate of `scheme` whose frame is exactly `frame_len` bytes.
    fn frame_of(scheme: Scheme, frame_len: usize) -> Bytes {
        let mut frame = vec![0u8; frame_len];
        frame[0] = FINALIZATION;
        frame[1] = scheme as u8;
        frame.into()
    }

    // Peers use the version to identify the frame layout. An incompatible
    // layout must use a new version.
    #[test]
    fn v1_frame_layout_is_frozen() {
        assert_eq!(Version::V1.capability().name.as_ref(), "tempo");
        assert_eq!(Version::V1.capability().version, 1);
        assert_eq!(
            Version::V1.protocol(),
            Protocol::new(Version::V1.capability(), 1)
        );

        let certificate = golden_certificate();
        assert_eq!(certificate.scheme(), Scheme::Bls12381Threshold);
        assert_eq!(certificate.round(), round(0, 1));
        let finalization =
            TestFinalization::decode(commonware_codec::Copying(&certificate.finalization()[..]))
                .unwrap();
        assert_eq!(
            Certificate::new(Scheme::Bls12381Threshold, &finalization),
            certificate
        );
        assert_eq!(
            Version::V1
                .encode(&Message::Finalization(certificate))
                .unwrap()
                .as_ref(),
            GOLDEN_V1
        );
    }

    #[test_case(Message::Announce(round(1, 2)), &[0x00, 0x01, 0x02])]
    #[test_case(Message::Get { after: round(3, 300) }, &[0x02, 0x03, 0xac, 0x02])]
    #[test_case(Message::Graft, &[0x03])]
    #[test_case(Message::Prune, &[0x04])]
    #[test_case(Message::Choke, &[0x05])]
    #[test_case(Message::Finalization(golden_certificate()), GOLDEN_V2)]
    fn v2_frame_layout_is_frozen(message: Message, frame: &'static [u8]) {
        assert_eq!(Version::V2.capability().name.as_ref(), "tempo");
        assert_eq!(Version::V2.capability().version, 2);
        assert_eq!(
            Version::V2.protocol(),
            Protocol::new(Version::V2.capability(), 6)
        );

        let frame = Bytes::from_static(frame);
        assert_eq!(Version::V2.encode(&message).unwrap(), frame);
        assert_eq!(Version::V2.decode(&frame).unwrap(), message);
    }

    #[test]
    fn v1_carries_only_bls_finalizations() {
        let Message::Finalization(ml_dsa) = Version::V2
            .decode(&frame_of(Scheme::MlDsa65, 4096))
            .unwrap()
        else {
            panic!("frame is a finalization");
        };
        assert_eq!(ml_dsa.scheme(), Scheme::MlDsa65);

        assert_eq!(Version::V1.encode(&Message::Finalization(ml_dsa)), None);
        assert_eq!(Version::V1.encode(&Message::Announce(round(0, 1))), None);
        assert_eq!(
            Version::V1.encode(&Message::Get { after: round(0, 1) }),
            None
        );
        assert_eq!(Version::V1.encode(&Message::Graft), None);
        assert_eq!(Version::V1.encode(&Message::Prune), None);
        assert_eq!(Version::V1.encode(&Message::Choke), None);
    }

    #[test_case(Scheme::Bls12381Threshold, MAX_BLS_FRAME_BYTES)]
    #[test_case(Scheme::MlDsa65, MAX_FRAME_BYTES)]
    fn finalization_size_is_limited_per_scheme(scheme: Scheme, limit: usize) {
        let Message::Finalization(certificate) =
            Version::V2.decode(&frame_of(scheme, limit)).unwrap()
        else {
            panic!("frame is a finalization");
        };
        assert_eq!(certificate.scheme(), scheme);
        assert_eq!(certificate.finalization().len(), limit - 2);

        assert!(matches!(
            Version::V2.decode(&frame_of(scheme, limit + 1)),
            Err(FrameError::Oversized { size }) if size == limit + 1
        ));
    }

    #[test]
    fn v1_frame_size_is_limited() {
        let mut frame = vec![0u8; MAX_BLS_FRAME_BYTES + 1];
        frame[0] = NEW_FINALIZATION;
        assert!(matches!(
            Version::V1.decode(&frame.into()),
            Err(FrameError::Oversized { size }) if size == MAX_BLS_FRAME_BYTES + 1
        ));
    }

    #[test_case(Version::V1, &[] => matches Err(FrameError::Empty) ; "v1 empty")]
    #[test_case(Version::V2, &[] => matches Err(FrameError::Empty) ; "v2 empty")]
    #[test_case(Version::V1, &[0x01, 0xff] => matches Err(FrameError::UnknownMessage(1)) ; "v1 unknown message")]
    #[test_case(Version::V2, &[0x06] => matches Err(FrameError::UnknownMessage(6)) ; "v2 unknown message")]
    #[test_case(Version::V1, &[0x00] => matches Err(FrameError::InvalidFinalization(_)) ; "v1 finalization without round")]
    #[test_case(Version::V2, &[0x01] => matches Err(FrameError::MissingScheme) ; "finalization without scheme")]
    #[test_case(Version::V2, &[0x01, 0x02, 0x00, 0x01] => matches Err(FrameError::UnknownScheme(2)) ; "unknown scheme")]
    #[test_case(Version::V2, &[0x01, 0x00, 0x00] => matches Err(FrameError::InvalidFinalization(_)) ; "finalization with half a round")]
    #[test_case(Version::V2, &[0x00] => matches Err(FrameError::InvalidRound(_)) ; "announce without round")]
    #[test_case(Version::V2, &[0x00, 0x01, 0x02, 0x03] => matches Err(FrameError::InvalidRound(_)) ; "announce with trailing bytes")]
    #[test_case(Version::V2, &[0x02, 0x01] => matches Err(FrameError::InvalidRound(_)) ; "get with half a round")]
    #[test_case(Version::V2, &[0x03, 0x00] => matches Err(FrameError::TrailingBytes) ; "graft with payload")]
    #[test_case(Version::V2, &[0x04, 0x00] => matches Err(FrameError::TrailingBytes) ; "prune with payload")]
    #[test_case(Version::V2, &[0x05, 0x00] => matches Err(FrameError::TrailingBytes) ; "choke with payload")]
    fn malformed_frame_is_rejected(
        version: Version,
        frame: &'static [u8],
    ) -> Result<Message, FrameError> {
        version.decode(&Bytes::from_static(frame))
    }

    #[test]
    fn oversized_control_frame_is_rejected() {
        let mut frame = vec![0x80u8; MAX_CONTROL_FRAME_BYTES + 1];
        frame[0] = ANNOUNCE;
        assert!(matches!(
            Version::V2.decode(&frame.into()),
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
                        round,
                        finalization: finalization.into(),
                    })
                }),
        ]
    }

    proptest! {
        #[test]
        fn v2_messages_round_trip(message in any_message()) {
            let frame = Version::V2.encode(&message).unwrap();
            prop_assert_eq!(Version::V2.decode(&frame).unwrap(), message);
        }

        // An accepted frame has one encoding, so two frames that differ never
        // decode to the same message.
        #[test]
        fn accepted_frames_are_canonical(
            v2 in any::<bool>(),
            frame in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let version = if v2 { Version::V2 } else { Version::V1 };
            let frame = Bytes::from(frame);
            if let Ok(message) = version.decode(&frame) {
                prop_assert_eq!(version.encode(&message).unwrap(), frame);
            }
        }

        // The control messages fit the limit a validator applies to every
        // inbound frame.
        #[test]
        fn control_messages_fit_the_control_limit(message in any_message()) {
            if !matches!(message, Message::Finalization(_)) {
                let frame = Version::V2.encode(&message).unwrap();
                prop_assert!(frame.len() <= MAX_CONTROL_FRAME_BYTES);
            }
        }
    }
}

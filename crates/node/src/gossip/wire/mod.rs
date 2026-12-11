//! Frame formats of the `tempo` subprotocol.
//!
//! Each version of the protocol has its own module. In [`v1`] every node
//! pushes every certificate to every peer. In [`v2`] a node sends a
//! certificate only to a peer that asked for it. This module holds what the two
//! share: the [`Version`] that peers negotiate and the [`Certificate`] that
//! both carry.

pub mod v1;
pub mod v2;

use alloy_primitives::Bytes;
use commonware_codec::{Encode as _, ReadExt as _};
use commonware_consensus::{simplex::types::Finalization, types::Round};
use commonware_cryptography::{Digest, certificate};
use reth_ethereum::network::eth_wire::{Capability, protocol::Protocol};

/// Name used during the `RLPx` handshake.
const NAME: &str = "tempo";

/// A version of the protocol.
///
/// Peers negotiate only the name and version, and use the highest version
/// both announce. Add a version if a frame layout changes. A new certificate
/// layout takes a new [`Scheme`] instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// Every certificate is pushed to every peer. See [`v1`].
    V1,
    /// Certificates are sent only to peers that asked for them. See [`v2`].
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
            Self::V1 => Protocol::new(self.capability(), v1::MESSAGE_COUNT),
            Self::V2 => Protocol::new(self.capability(), v2::MESSAGE_COUNT),
        }
    }

    /// Largest frame a node accepts from a peer speaking this version.
    ///
    /// A node that does not ingest certificates still answers the requests of
    /// `tempo/2`, which all fit [`v2::MAX_CONTROL_FRAME_BYTES`].
    pub const fn max_frame_bytes(self, ingest: bool) -> usize {
        match (self, ingest) {
            (Self::V1, _) => v1::MAX_FRAME_BYTES,
            (Self::V2, true) => v2::MAX_FRAME_BYTES,
            (Self::V2, false) => v2::MAX_CONTROL_FRAME_BYTES,
        }
    }
}

/// The signature scheme of a certificate.
///
/// The value of a scheme is the byte that names it in a `tempo/2` frame.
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

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    // Peers negotiate only the name and version, and count message IDs from
    // the number each version reserves.
    #[test_case(Version::V1, 1, 1)]
    #[test_case(Version::V2, 2, 6)]
    fn handshake_values_are_frozen(version: Version, number: usize, messages: u8) {
        assert_eq!(version.capability().name.as_ref(), "tempo");
        assert_eq!(version.capability().version, number);
        assert_eq!(
            version.protocol(),
            Protocol::new(version.capability(), messages)
        );
    }
}

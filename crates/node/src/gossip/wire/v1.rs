//! Frame format of `tempo/1`.
//!
//! The version has one message, `NewFinalization`. Its frame is the message
//! ID `0x00` followed by a Simplex finalization with a BLS12-381 threshold
//! certificate, and is at most 1 KiB long.
//!
//! Every node sends every certificate to every peer, and a peer may send one
//! at any time. The layout is frozen. Certificates of other schemes travel only
//! over [`tempo/2`](super::v2).

use alloy_primitives::{
    Bytes,
    bytes::{BufMut as _, BytesMut},
};

use super::{Certificate, FrameError, Scheme};

/// Number of message IDs the version reserves.
pub(super) const MESSAGE_COUNT: u8 = 1;

/// Message ID of `NewFinalization`.
pub(in crate::gossip) const NEW_FINALIZATION: u8 = 0x00;

/// Largest frame.
///
/// Threshold certificates are much smaller. This limit reduces the work a peer
/// can request before signature verification.
pub(super) const MAX_FRAME_BYTES: usize = 1024;

/// Encodes a certificate as a `NewFinalization` frame.
///
/// Returns `None` for a certificate of another scheme than
/// [`Scheme::Bls12381Threshold`], which this version cannot carry.
pub fn encode(certificate: &Certificate) -> Option<Bytes> {
    if certificate.scheme != Scheme::Bls12381Threshold {
        return None;
    }
    let mut frame = BytesMut::with_capacity(1 + certificate.finalization.len());
    frame.put_u8(NEW_FINALIZATION);
    frame.put_slice(&certificate.finalization);
    Some(frame.freeze().into())
}

/// Decodes a `NewFinalization` frame.
///
/// The certificate is checked only as far as its round and size. Its signature
/// is for the consensus layer to judge.
pub fn decode(frame: &Bytes) -> Result<Certificate, FrameError> {
    let (&id, _) = frame.split_first().ok_or(FrameError::Empty)?;
    if id != NEW_FINALIZATION {
        return Err(FrameError::UnknownMessage(id));
    }
    if frame.len() > MAX_FRAME_BYTES {
        return Err(FrameError::Oversized { size: frame.len() });
    }
    Certificate::decode(Scheme::Bls12381Threshold, frame.slice(1..))
}

#[cfg(test)]
mod tests {
    use commonware_codec::DecodeExt as _;
    use commonware_consensus::{
        simplex::{scheme::bls12381_threshold::vrf, types::Finalization},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        bls12381::primitives::variant::MinSig, ed25519::PublicKey, sha256,
    };
    use proptest::prelude::*;
    use test_case::test_case;

    use super::*;

    type TestFinalization = Finalization<vrf::Scheme<PublicKey, MinSig>, sha256::Digest>;

    /// A frame carrying a BLS threshold certificate for epoch 0, view 1.
    const GOLDEN: &[u8] = &alloy_primitives::hex!(
        "000001000000000000000000000000000000000000000000000000000000000000000001893a6fba4f0630edd4f1f610258f9b3a1e1fbf9c1abefaea77a62bfd27b0dea1d448c4b4b992fa094bf96c8789b49cfa8565f0bc98152e274fd6d0e3b85955736432cdca1a52201ff244bf69a65b566ffbcf642a53a23e66b4d9bd6819dd95cc"
    );

    // Peers use the version to identify the frame layout. An incompatible
    // layout must use a new version.
    #[test]
    fn frame_layout_is_frozen() {
        let certificate = decode(&Bytes::from_static(GOLDEN)).unwrap();
        assert_eq!(certificate.scheme(), Scheme::Bls12381Threshold);
        assert_eq!(certificate.round(), Round::new(Epoch::zero(), View::new(1)));
        assert_eq!(certificate.finalization().as_ref(), &GOLDEN[1..]);

        let finalization =
            TestFinalization::decode(commonware_codec::Copying(&certificate.finalization()[..]))
                .unwrap();
        assert_eq!(
            Certificate::new(Scheme::Bls12381Threshold, &finalization),
            certificate
        );
        assert_eq!(encode(&certificate).unwrap().as_ref(), GOLDEN);
    }

    #[test]
    fn certificate_of_another_scheme_is_not_encoded() {
        let certificate = Certificate {
            scheme: Scheme::MlDsa65,
            finalization: Bytes::from_static(&GOLDEN[1..]),
        };

        assert_eq!(encode(&certificate), None);
    }

    #[test]
    fn frame_size_is_limited() {
        // An all-zero frame is a `NewFinalization` for epoch 0, view 0.
        let largest = Bytes::from(vec![0u8; MAX_FRAME_BYTES]);
        let certificate = decode(&largest).unwrap();
        assert_eq!(certificate.finalization().len(), MAX_FRAME_BYTES - 1);

        assert!(matches!(
            decode(&vec![0u8; MAX_FRAME_BYTES + 1].into()),
            Err(FrameError::Oversized { size }) if size == MAX_FRAME_BYTES + 1
        ));
    }

    #[test_case(&[] => matches Err(FrameError::Empty) ; "empty")]
    #[test_case(&[0x01, 0xff] => matches Err(FrameError::UnknownMessage(1)) ; "unknown message")]
    #[test_case(&[0x00] => matches Err(FrameError::InvalidFinalization(_)) ; "finalization without round")]
    #[test_case(&[0x00, 0x00] => matches Err(FrameError::InvalidFinalization(_)) ; "finalization with half a round")]
    fn malformed_frame_is_rejected(frame: &'static [u8]) -> Result<Certificate, FrameError> {
        decode(&Bytes::from_static(frame))
    }

    proptest! {
        // An accepted frame has one encoding, so two frames that differ never
        // decode to the same certificate.
        #[test]
        fn accepted_frames_are_canonical(frame in proptest::collection::vec(any::<u8>(), 0..64)) {
            let frame = Bytes::from(frame);
            if let Ok(certificate) = decode(&frame) {
                prop_assert_eq!(encode(&certificate), Some(frame));
            }
        }
    }
}

//! The zone block as simplex and marshal see it.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::B256;
use alloy_rlp::{BufMut, Encodable as _};
use commonware_codec::{Buf, EncodeSize, Read, Write};
use commonware_consensus::{Heightable, types::Height};
use commonware_cryptography::{Digested, Digestible, sha256};
use reth_primitives_traits::SealedBlock;

/// Commonware digest of a zone block: its 32-byte execution block hash.
pub(crate) type Digest = sha256::Digest;

/// A sealed zone execution block, identified to consensus by its block hash.
///
/// Decoding only checks the RLP encoding. Every rule a zone block must satisfy is checked by
/// [`super::application::ZoneApplication`] before this node votes for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block(SealedBlock<tempo_primitives::Block>);

impl Block {
    /// Wraps a sealed zone execution block.
    pub(crate) const fn new(block: SealedBlock<tempo_primitives::Block>) -> Self {
        Self(block)
    }

    /// The wrapped execution block.
    pub(crate) const fn sealed_block(&self) -> &SealedBlock<tempo_primitives::Block> {
        &self.0
    }
}

/// Converts an execution block hash into its commonware digest.
pub(crate) const fn digest(hash: B256) -> Digest {
    sha256::Digest(hash.0)
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.encode(buf);
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.0.length()
    }
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        // The RLP list header is a few bytes, so it is contained in the first chunk.
        let header = alloy_rlp::Header::decode(&mut buf.chunk()).map_err(|err| {
            commonware_codec::Error::Wrapped("reading RLP block header", err.into())
        })?;
        let length = header.length_with_payload();
        if length > buf.remaining() {
            return Err(commonware_codec::Error::EndOfBuffer);
        }
        let bytes = buf.copy_to_bytes(length);
        let mut encoded = bytes.as_ref();
        let block =
            <tempo_primitives::Block as reth_primitives_traits::Block>::decode_sealed(&mut encoded)
                .map_err(|err| commonware_codec::Error::Wrapped("reading RLP block", err.into()))?;
        if !encoded.is_empty() {
            return Err(commonware_codec::Error::Invalid(
                "Block",
                "trailing bytes inside the RLP block",
            ));
        }
        Ok(Self(block))
    }
}

impl Digestible for Block {
    type Digest = Digest;

    fn digest(&self) -> Self::Digest {
        digest(self.0.hash())
    }
}

/// The digest is the sealed hash, so wrapping a block computes nothing.
impl From<Block> for Digested<Block> {
    fn from(block: Block) -> Self {
        let digest = block.digest();
        Self::precomputed(block, digest)
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        Height::new(self.0.number())
    }
}

impl commonware_consensus::Block for Block {
    fn parent(&self) -> Digest {
        digest(self.0.parent_hash())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use tempo_primitives::TempoHeader;

    /// An empty block at `number` on `parent`, valid only as an encoding.
    pub(crate) fn block(number: u64, parent: B256, timestamp: u64) -> Block {
        let header = TempoHeader {
            inner: alloy_consensus::Header {
                number,
                parent_hash: parent,
                timestamp,
                ..Default::default()
            },
            ..Default::default()
        };
        Block::new(SealedBlock::seal_slow(tempo_primitives::Block {
            header,
            body: Default::default(),
        }))
    }

    #[test]
    fn round_trips_and_keys_by_block_hash() {
        let block = block(7, B256::repeat_byte(0x11), 0);
        let decoded = Block::decode(block.encode()).unwrap();
        assert_eq!(decoded, block);
        assert_eq!(decoded.digest(), digest(block.sealed_block().hash()));
        assert_eq!(
            commonware_consensus::Block::parent(&decoded),
            digest(B256::repeat_byte(0x11))
        );
        assert_eq!(decoded.height(), Height::new(7));
    }

    #[test]
    fn rejects_trailing_and_truncated_encodings() {
        let encoded = block(7, B256::ZERO, 0).encode();
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(matches!(
            Block::decode(commonware_codec::Copying(trailing.as_slice())),
            Err(commonware_codec::Error::ExtraData(1))
        ));
        assert!(matches!(
            Block::decode(commonware_codec::Copying(&encoded[..encoded.len() - 1])),
            Err(commonware_codec::Error::Wrapped(
                "reading RLP block header",
                _
            ))
        ));
    }
}

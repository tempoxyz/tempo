//! Items that are written to chain.

use std::num::NonZeroU32;

use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, RangeCfg, Read, ReadExt, Write, varint::UInt};
#[cfg(feature = "commonware-consensus")]
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::Output,
        primitives::{
            sharing::{ModeVersion, Sharing},
            variant::{MinSig, Variant},
        },
    },
    ed25519::PublicKey,
};
use commonware_utils::{NZU32, ordered};
use tempo_pq::scheme::FalconKeys;

const MAX_VALIDATORS: NonZeroU32 = NZU32!(u16::MAX as u32);

/// Set in the byte that holds [`OnchainDkgOutcome::is_next_full_dkg`] (bit 0) when
/// [`OnchainDkgOutcome::pq_keys`] follow.
const HAS_PQ_KEYS: u8 = 0b10;

/// The output of a DKG ceremony, as [`OnchainDkgOutcome::output`] carries it.
pub type CeremonyOutput = Output<MinSig, PublicKey>;

/// The outcome of a DKG ceremony as it is written to the chain.
///
/// This DKG outcome can encode up to [`u16::MAX`] validators. Note that in
/// practice this far exceeds the maximum size permitted header size and so
/// is likely out of reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnchainDkgOutcome {
    /// The epoch for which this outcome is used, encoded as an unsigned varint.
    pub epoch: u64,

    /// The output of the DKG ceremony. Contains the shared public polynomial,
    /// and the players in the ceremony (which will be the dealers for the
    /// epoch encoded with this output).
    pub output: Output<MinSig, PublicKey>,

    /// The next players. These will be the players in the DKG ceremony running
    /// during `epoch`.
    pub next_players: ordered::Set<PublicKey>,

    /// Whether the next DKG ceremony should be a full ceremony (new polynomial)
    /// instead of a reshare. Set when `nextFullDkgCeremony == epoch`.
    pub is_next_full_dkg: bool,

    /// The Falcon-512 keys of the epoch's signers ([`Self::players`]) that registered one, as
    /// ValidatorConfigV2 holds them in the pre-state of the boundary block.
    ///
    /// Fixing the keys here, once per epoch, gives every node the same keys for the epoch from
    /// the boundary header alone. A signer without a key cannot sign the post-quantum half of
    /// a vote. Encoded after the other fields only when not empty, and flagged in the byte that
    /// holds `is_next_full_dkg` (bit 1), so outcomes without keys keep their earlier encoding
    /// and decoding never depends on how many bytes follow.
    pub pq_keys: FalconKeys,
}

impl OnchainDkgOutcome {
    /// Returns the epoch for which this outcome is used.
    #[cfg(feature = "commonware-consensus")]
    pub fn epoch(&self) -> Epoch {
        Epoch::new(self.epoch)
    }

    pub fn dealers(&self) -> &ordered::Set<PublicKey> {
        self.output.dealers()
    }

    pub fn players(&self) -> &ordered::Set<PublicKey> {
        self.output.players()
    }

    pub fn next_players(&self) -> &ordered::Set<PublicKey> {
        &self.next_players
    }

    pub fn sharing(&self) -> &Sharing<MinSig> {
        self.output.public()
    }

    pub fn network_identity(&self) -> &<MinSig as Variant>::Public {
        self.sharing().public()
    }
}

impl Write for OnchainDkgOutcome {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.epoch).write(buf);
        self.output.write(buf);
        self.next_players.write(buf);
        let flags = u8::from(self.is_next_full_dkg)
            | if self.pq_keys.is_empty() {
                0
            } else {
                HAS_PQ_KEYS
            };
        flags.write(buf);
        if !self.pq_keys.is_empty() {
            self.pq_keys.write(buf);
        }
    }
}

impl Read for OnchainDkgOutcome {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let epoch = UInt::<u64>::read(buf)?.into();
        let output: CeremonyOutput = Read::read_cfg(buf, &(MAX_VALIDATORS, ModeVersion::v0()))?;
        let next_players = Read::read_cfg(
            buf,
            &(RangeCfg::from(1..=(MAX_VALIDATORS.get() as usize)), ()),
        )?;
        let flags = u8::read(buf)?;
        if flags & !(1 | HAS_PQ_KEYS) != 0 {
            return Err(commonware_codec::Error::Invalid(
                "OnchainDkgOutcome",
                "unknown flags in the full DKG byte",
            ));
        }
        let is_next_full_dkg = flags & 1 != 0;
        let pq_keys = if flags & HAS_PQ_KEYS != 0 {
            let pq_keys: FalconKeys = Read::read_cfg(
                buf,
                &(RangeCfg::from(1..=(MAX_VALIDATORS.get() as usize)), (), ()),
            )?;
            if pq_keys.iter().any(|key| output.players().position(key).is_none()) {
                return Err(commonware_codec::Error::Invalid(
                    "OnchainDkgOutcome",
                    "post-quantum key of an identity that is not a signer",
                ));
            }
            pq_keys
        } else {
            FalconKeys::default()
        };
        Ok(Self {
            epoch,
            output,
            next_players,
            is_next_full_dkg,
            pq_keys,
        })
    }
}

impl EncodeSize for OnchainDkgOutcome {
    fn encode_size(&self) -> usize {
        UInt(self.epoch).encode_size()
            + self.output.encode_size()
            + self.next_players.encode_size()
            + self.is_next_full_dkg.encode_size()
            + if self.pq_keys.is_empty() {
                0
            } else {
                self.pq_keys.encode_size()
            }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl OnchainDkgOutcome {
    /// The outcome of a DKG dealt to new `players` for `epoch`, who are also the next players.
    /// The dealing is seeded with `epoch`, so the same arguments give the same outcome.
    pub fn dealt(epoch: u64, players: usize) -> Self {
        use commonware_cryptography::{
            Signer as _,
            bls12381::{dkg::feldman_desmedt as dkg, primitives::sharing::Mode},
            ed25519::PrivateKey,
        };
        use commonware_math::algebra::Random as _;
        use commonware_utils::{N3f1, TryFromIterator as _};
        use rand::SeedableRng as _;

        let mut rng = rand::rngs::StdRng::seed_from_u64(epoch);
        let keys =
            std::iter::repeat_with(|| PrivateKey::random(&mut rng).public_key()).take(players);
        let players = ordered::Set::try_from_iter(keys).expect("random keys are distinct");
        let (output, shares) = dkg::deal::<_, _, N3f1>(&mut rng, Mode::NonZeroCounter, players)
            .expect("a DKG deals to distinct players");
        Self {
            epoch,
            output,
            next_players: shares.keys().clone(),
            is_next_full_dkg: false,
            pq_keys: FalconKeys::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OnchainDkgOutcome;
    use commonware_codec::{Encode as _, EncodeSize as _, ReadExt as _};
    use commonware_consensus::types::Epoch;

    #[test]
    fn onchain_dkg_outcome_roundtrip() {
        let mut on_chain = OnchainDkgOutcome::dealt(42, 10);
        // Preserve Commonware Epoch's wire encoding, including varint boundaries.
        let payload = on_chain.encode()[Epoch::new(on_chain.epoch).encode_size()..].to_vec();
        for epoch in [0, 127, 128, 16383, 16384, u64::MAX] {
            let prefix = Epoch::new(epoch).encode();
            on_chain.epoch = epoch;
            #[cfg(feature = "commonware-consensus")]
            assert_eq!(on_chain.epoch(), Epoch::new(epoch));
            let bytes = on_chain.encode();
            assert_eq!(&bytes[..prefix.len()], prefix.as_ref());
            assert_eq!(&bytes[prefix.len()..], payload);
            assert_eq!(bytes.len(), on_chain.encode_size());
            assert_eq!(
                OnchainDkgOutcome::read(&mut commonware_codec::Copying(bytes.as_ref())).unwrap(),
                on_chain
            );
        }
    }

    #[test]
    fn pq_keys_roundtrip_and_keep_the_encoding_without_keys() {
        use commonware_cryptography::Signer as _;
        use commonware_math::algebra::Random as _;
        use commonware_utils::TryFromIterator as _;
        use rand::SeedableRng as _;

        let mut outcome = OnchainDkgOutcome::dealt(7, 4);
        let without_keys = outcome.encode();

        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        let keys = outcome
            .players()
            .iter()
            .take(3)
            .map(|player| {
                let key = tempo_pq::scheme::FalconPrivateKey::random(&mut rng).public_key();
                (player.clone(), key)
            });
        outcome.pq_keys = tempo_pq::scheme::FalconKeys::try_from_iter(keys).unwrap();
        let with_keys = outcome.encode();
        assert_eq!(with_keys.len(), outcome.encode_size());
        // Only the full-DKG byte differs (its keys flag is set) before the keys are appended.
        let flag = without_keys.len() - 1;
        assert_eq!(&with_keys[..flag], &without_keys[..flag]);
        assert_eq!(with_keys[flag], without_keys[flag] | super::HAS_PQ_KEYS);
        assert_eq!(
            OnchainDkgOutcome::read(&mut commonware_codec::Copying(with_keys.as_ref())).unwrap(),
            outcome
        );
    }

    #[test]
    fn outcome_without_keys_decodes_inside_a_longer_buffer() {
        let outcome = OnchainDkgOutcome::dealt(7, 4);
        let mut bytes = outcome.encode().to_vec();
        bytes.extend_from_slice(&[0, 1, 2, 3]);
        let mut buf = commonware_codec::Copying(bytes.as_ref());
        assert_eq!(OnchainDkgOutcome::read(&mut buf).unwrap(), outcome);
    }

    #[test]
    fn pq_keys_of_non_signers_are_rejected() {
        use commonware_cryptography::Signer as _;
        use commonware_math::algebra::Random as _;
        use commonware_utils::TryFromIterator as _;
        use rand::SeedableRng as _;

        let mut outcome = OnchainDkgOutcome::dealt(7, 4);
        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        let stranger = commonware_cryptography::ed25519::PrivateKey::random(&mut rng).public_key();
        let key = tempo_pq::scheme::FalconPrivateKey::random(&mut rng).public_key();
        outcome.pq_keys = tempo_pq::scheme::FalconKeys::try_from_iter([(stranger, key)]).unwrap();
        let bytes = outcome.encode();
        assert!(OnchainDkgOutcome::read(&mut commonware_codec::Copying(bytes.as_ref())).is_err());
    }
}

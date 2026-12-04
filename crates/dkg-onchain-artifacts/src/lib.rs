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
    ml_dsa::{self, MlDsa65},
};
use commonware_utils::{NZU32, ordered};

const MAX_VALIDATORS: NonZeroU32 = NZU32!(u16::MAX as u32);

/// Set in the byte that holds [`OnchainDkgOutcome::is_next_full_dkg`] (bit 0) when
/// [`OnchainDkgOutcome::ml_dsa_keys`] follow.
const HAS_ML_DSA_KEYS: u8 = 0b10;

/// The output of a DKG ceremony, as [`OnchainDkgOutcome::output`] carries it.
pub type CeremonyOutput = Output<MinSig, PublicKey>;

/// Mapping from validator Ed25519 identity key to ML-DSA-65 public key.
pub type MlDsaKeys = ordered::Map<PublicKey, ml_dsa::PublicKey<MlDsa65>>;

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

    /// ML-DSA-65 public keys of validators participating in this epoch (and next players).
    /// Encoded after the full-DKG byte only when non-empty, flagged by bit 1.
    pub ml_dsa_keys: MlDsaKeys,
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

    /// Returns the ML-DSA-65 public keys carried by this outcome.
    pub fn ml_dsa_keys(&self) -> &MlDsaKeys {
        &self.ml_dsa_keys
    }
}

impl Write for OnchainDkgOutcome {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.epoch).write(buf);
        self.output.write(buf);
        self.next_players.write(buf);
        let flags = u8::from(self.is_next_full_dkg)
            | if self.ml_dsa_keys.is_empty() {
                0
            } else {
                HAS_ML_DSA_KEYS
            };
        flags.write(buf);
        if !self.ml_dsa_keys.is_empty() {
            self.ml_dsa_keys.write(buf);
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
        if flags & !(1 | HAS_ML_DSA_KEYS) != 0 {
            return Err(commonware_codec::Error::Invalid(
                "OnchainDkgOutcome",
                "unknown flags in the full DKG byte",
            ));
        }
        let is_next_full_dkg = flags & 1 != 0;
        let ml_dsa_keys = if flags & HAS_ML_DSA_KEYS != 0 {
            Read::read_cfg(
                buf,
                &(RangeCfg::from(1..=(MAX_VALIDATORS.get() as usize)), (), ()),
            )?
        } else {
            MlDsaKeys::default()
        };
        Ok(Self {
            epoch,
            output,
            next_players,
            is_next_full_dkg,
            ml_dsa_keys,
        })
    }
}

impl EncodeSize for OnchainDkgOutcome {
    fn encode_size(&self) -> usize {
        UInt(self.epoch).encode_size()
            + self.output.encode_size()
            + self.next_players.encode_size()
            + self.is_next_full_dkg.encode_size()
            + if self.ml_dsa_keys.is_empty() {
                0
            } else {
                self.ml_dsa_keys.encode_size()
            }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl OnchainDkgOutcome {
    /// The outcome of a DKG dealt to new `players` for `epoch`, who are also the next players.
    /// The dealing is seeded with `epoch`, so the same arguments give the same outcome.
    pub fn dealt(epoch: u64, players: usize) -> Self {
        use commonware_codec::{DecodeExt as _, Encode as _};
        use commonware_cryptography::{
            Hasher as _, Sha256, Signer as _,
            bls12381::{dkg::feldman_desmedt as dkg, primitives::sharing::Mode},
            ed25519::PrivateKey,
        };
        use commonware_math::algebra::Random as _;
        use commonware_utils::{N3f1, TryFromIterator as _};
        use rand::SeedableRng as _;

        let mut rng = rand::rngs::StdRng::seed_from_u64(epoch);
        let private_keys: Vec<_> = std::iter::repeat_with(|| PrivateKey::random(&mut rng))
            .take(players)
            .collect();
        let ml_dsa_keys = MlDsaKeys::try_from_iter(private_keys.iter().map(|sk| {
            let seed = Sha256::hash(&[b"TEMPO_ML_DSA_65_KEY_V1", sk.encode().as_ref()]);
            let ml_sk =
                ml_dsa::PrivateKey::<MlDsa65>::decode(commonware_codec::Copying(seed.as_ref()))
                    .expect("sha256 digest is 32 bytes");
            (sk.public_key(), ml_sk.public_key())
        }))
        .expect("random keys are distinct");
        let players = ordered::Set::try_from_iter(private_keys.iter().map(PrivateKey::public_key))
            .expect("random keys are distinct");
        let (output, shares) = dkg::deal::<_, _, N3f1>(&mut rng, Mode::NonZeroCounter, players)
            .expect("a DKG deals to distinct players");
        Self {
            epoch,
            output,
            next_players: shares.keys().clone(),
            is_next_full_dkg: false,
            ml_dsa_keys,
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
        let mut on_chain = OnchainDkgOutcome::dealt(42, 4);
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
}

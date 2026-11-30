//! Hankie QMDB witness validation (hankie decision 47).
//!
//! Each item in `TempoStateWitness::node_pool` is one `commonware-codec` encoded
//! [`StateProof`] returned by `hankie-rpc`'s `eth_getMultiProof`:
//!
//! - tag `0`: absent key (32-byte [`StateKey`] + `current::ordered::ExclusionProof`)
//! - tag `1`: present key (ordered `Update` operation + `current::proof::OperationProof`)
//!
//! [`QmdbWitnessPool`] decodes the pool once and indexes proofs by [`StateKey`]. Because a
//! Zone batch can span multiple L1 checkpoints with distinct state roots, each key holds a
//! list of proofs; a read succeeds when a proof in that bucket verifies against the requested
//! checkpoint's `state_root` using SHA-256.

use std::collections::HashMap;

use alloy_primitives::{Address, B256, Bytes, U256};
use bytes::{Buf as _, BufMut};
use commonware_codec::{
    Buf, Copying, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::{Hasher as _, Sha256, sha256};
use commonware_storage::{
    merkle::mmr,
    qmdb::{
        any::ordered,
        current::{ordered::proof::constant::ExclusionProof, proof::constant::OperationProof},
        value::VariableEncoding,
    },
};
use commonware_utils::sequence::FixedBytes;
use thiserror::Error;

/// Hankie's state keys are `Sha256(tag || payload)`.
const KEY_LENGTH: usize = 32;

const ACCOUNT_TAG: u8 = 0;
const SLOT_TAG: u8 = 1;

const ACCOUNT_VALUE: u8 = 0;
const SLOT_VALUE: u8 = 1;
const GENESIS_VALUE: u8 = 2;
const BATCH_VALUE: u8 = 3;
const FILLING_VALUE: u8 = 4;

/// The bitmap chunk size of hankie's QMDB, in bytes.
const CHUNK: usize = 32;

/// Proof tags in `Option`'s order: `None` is 0 and `Some` is 1.
const ABSENT: u8 = 0;
const PRESENT: u8 = 1;

pub(crate) type StateKey = FixedBytes<KEY_LENGTH>;
type Encoding = VariableEncoding<StateValue>;
type Operation = ordered::Operation<mmr::Family, StateKey, Encoding>;
type Update = ordered::Update<StateKey, Encoding>;

/// Errors returned while decoding or verifying hankie QMDB state proofs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum QmdbWitnessError {
    #[error("invalid QMDB state proof encoding")]
    InvalidProofEncoding,
    #[error("QMDB witness is missing proof for account {address}")]
    MissingAccountProof { address: Address },
    #[error("QMDB witness is missing proof for account {address} slot {slot}")]
    MissingStorageProof { address: Address, slot: U256 },
    #[error("QMDB state proof does not verify against state root {state_root}")]
    InvalidProof { state_root: B256 },
    #[error("QMDB state proof returned an unexpected value kind")]
    UnexpectedValueKind,
}

/// An account as hankie's QMDB stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Account {
    pub(crate) nonce: u64,
    pub(crate) balance: U256,
    pub(crate) code_hash: B256,
    pub(crate) extension: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Checkpoint {
    Genesis,
    Batch { number: u64, last_output: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StateValue {
    Account(Account),
    Slot(U256),
    Checkpoint(Checkpoint),
    Filling(u64),
}

impl Write for StateValue {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Account(account) => {
                ACCOUNT_VALUE.write(buf);
                account.nonce.write(buf);
                account.balance.to_be_bytes::<32>().write(buf);
                account.code_hash.0.write(buf);
                account.extension.len().write(buf);
                buf.put_slice(&account.extension);
            }
            Self::Slot(value) => {
                SLOT_VALUE.write(buf);
                value.to_be_bytes::<32>().write(buf);
            }
            Self::Checkpoint(Checkpoint::Genesis) => GENESIS_VALUE.write(buf),
            Self::Checkpoint(Checkpoint::Batch {
                number,
                last_output,
            }) => {
                BATCH_VALUE.write(buf);
                number.write(buf);
                last_output.write(buf);
            }
            Self::Filling(written) => {
                FILLING_VALUE.write(buf);
                written.write(buf);
            }
        }
    }
}

impl EncodeSize for StateValue {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Account(account) => {
                8 + 32 + 32 + account.extension.len().encode_size() + account.extension.len()
            }
            Self::Slot(_) => 32,
            Self::Checkpoint(Checkpoint::Genesis) => 0,
            Self::Checkpoint(Checkpoint::Batch { .. }) => 16,
            Self::Filling(_) => 8,
        }
    }
}

impl Read for StateValue {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(match u8::read(buf)? {
            ACCOUNT_VALUE => Self::Account(Account {
                nonce: u64::read(buf)?,
                balance: U256::from_be_bytes(<[u8; 32]>::read(buf)?),
                code_hash: B256::new(<[u8; 32]>::read(buf)?),
                extension: Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..), ()))?.into(),
            }),
            SLOT_VALUE => Self::Slot(U256::from_be_bytes(<[u8; 32]>::read(buf)?)),
            GENESIS_VALUE => Self::Checkpoint(Checkpoint::Genesis),
            BATCH_VALUE => Self::Checkpoint(Checkpoint::Batch {
                number: u64::read(buf)?,
                last_output: u64::read(buf)?,
            }),
            FILLING_VALUE => Self::Filling(u64::read(buf)?),
            tag => return Err(CodecError::InvalidEnum(tag)),
        })
    }
}

/// The QMDB proof of one state key's value, or of its absence.
#[derive(Clone, Debug)]
enum StateProof {
    Present {
        update: Update,
        proof: OperationProof<mmr::Family, sha256::Digest, CHUNK>,
    },
    Absent {
        key: StateKey,
        proof: ExclusionProof<mmr::Family, StateKey, Encoding, sha256::Digest, CHUNK>,
    },
}

impl StateProof {
    fn key(&self) -> Option<&StateKey> {
        match self {
            Self::Present { update, .. } => Some(&update.key),
            Self::Absent { key, .. } => Some(key),
        }
    }

    fn verify(&self, key: &StateKey, root: &sha256::Digest) -> Result<Option<&StateValue>, ()> {
        match self {
            Self::Present { update, proof }
                if update.key == *key
                    && proof.verify::<Sha256, _>(Operation::Update(update.clone()), root) =>
            {
                Ok(Some(&update.value))
            }
            Self::Absent { key: absent, proof }
                if absent == key && proof.verify::<Sha256>(key, root) =>
            {
                Ok(None)
            }
            _ => Err(()),
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let max_digests = bytes.len() / 32 + 1;
        let mut buf = Copying(bytes);
        let proof = match u8::read(&mut buf)? {
            PRESENT => {
                let Operation::Update(update) = Operation::read_cfg(&mut buf, &((), ()))? else {
                    return Err(CodecError::Invalid("StateProof", "not an update"));
                };
                Self::Present {
                    update,
                    proof: OperationProof::read_cfg(&mut buf, &max_digests)?,
                }
            }
            ABSENT => Self::Absent {
                key: StateKey::read(&mut buf)?,
                proof: ExclusionProof::read_cfg(&mut buf, &(max_digests, ((), ()), ()))?,
            },
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        if buf.has_remaining() {
            return Err(CodecError::ExtraData(buf.remaining()));
        }
        Ok(proof)
    }
}

pub(crate) fn account_key(address: &Address) -> StateKey {
    StateKey::new(Sha256::hash(&[&[ACCOUNT_TAG], address.as_slice()]).0)
}

pub(crate) fn slot_key(address: &Address, slot: &U256) -> StateKey {
    StateKey::new(Sha256::hash(&[&[SLOT_TAG], address.as_slice(), &slot.to_be_bytes::<32>()]).0)
}

/// Decoded batch-wide pool of hankie QMDB state proofs, indexed by [`StateKey`].
pub(crate) struct QmdbWitnessPool {
    proofs: HashMap<StateKey, Vec<StateProof>>,
}

impl core::fmt::Debug for QmdbWitnessPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QmdbWitnessPool")
            .field("keys", &self.proofs.len())
            .finish()
    }
}

impl QmdbWitnessPool {
    /// Decodes every proof in `node_pool` and indexes them by the key they claim to prove.
    pub(crate) fn decode(node_pool: &[Bytes]) -> Result<Self, QmdbWitnessError> {
        let mut proofs: HashMap<StateKey, Vec<StateProof>> =
            HashMap::with_capacity(node_pool.len());
        for raw in node_pool {
            let proof =
                StateProof::decode(raw).map_err(|_| QmdbWitnessError::InvalidProofEncoding)?;
            let key = proof
                .key()
                .ok_or(QmdbWitnessError::InvalidProofEncoding)?
                .clone();
            proofs.entry(key).or_default().push(proof);
        }
        Ok(Self { proofs })
    }

    /// Reads and verifies `slot` of `account` against `state_root`.
    pub(crate) fn storage(
        &self,
        state_root: B256,
        account: Address,
        slot: U256,
    ) -> Result<U256, QmdbWitnessError> {
        let key = slot_key(&account, &slot);
        let Some(candidates) = self.proofs.get(&key) else {
            return Err(QmdbWitnessError::MissingStorageProof {
                address: account,
                slot,
            });
        };
        let root = sha256::Digest::from(state_root.0);
        for proof in candidates {
            if let Ok(value) = proof.verify(&key, &root) {
                return match value {
                    None => Ok(U256::ZERO),
                    Some(StateValue::Slot(v)) => Ok(*v),
                    Some(_) => Err(QmdbWitnessError::UnexpectedValueKind),
                };
            }
        }
        Err(QmdbWitnessError::InvalidProof { state_root })
    }

    /// Reads and verifies `account` against `state_root`.
    pub(crate) fn account(
        &self,
        state_root: B256,
        account: Address,
    ) -> Result<Option<Account>, QmdbWitnessError> {
        let key = account_key(&account);
        let Some(candidates) = self.proofs.get(&key) else {
            return Err(QmdbWitnessError::MissingAccountProof { address: account });
        };
        let root = sha256::Digest::from(state_root.0);
        for proof in candidates {
            if let Ok(value) = proof.verify(&key, &root) {
                return match value {
                    None => Ok(None),
                    Some(StateValue::Account(acc)) => Ok(Some(acc.clone())),
                    Some(_) => Err(QmdbWitnessError::UnexpectedValueKind),
                };
            }
        }
        Err(QmdbWitnessError::InvalidProof { state_root })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected keys are those of hankie's `key_hashes_match_tagged_sha256` test.
    #[test]
    fn state_keys_match_hankie() {
        use alloy_primitives::b256;

        let address = Address::repeat_byte(0x22);
        assert_eq!(
            account_key(&address).as_ref(),
            b256!("27f48c657d27581029a8d3075f9486b5e2b0cfa3d75890e183501ab3beba3dd0").as_slice()
        );
        assert_eq!(
            slot_key(&address, &U256::from(42)).as_ref(),
            b256!("890b504e57278e8ec08dd08c74c7853387477663770f509dfcb73d2f85b5a8a1").as_slice()
        );
    }

    #[test]
    fn empty_pool_reports_missing_proof() {
        let pool = QmdbWitnessPool::decode(&[]).unwrap();
        let addr = Address::repeat_byte(0x22);
        let slot = U256::from(7);
        assert_eq!(
            pool.storage(B256::ZERO, addr, slot).unwrap_err(),
            QmdbWitnessError::MissingStorageProof {
                address: addr,
                slot,
            }
        );
        assert_eq!(
            pool.account(B256::ZERO, addr).unwrap_err(),
            QmdbWitnessError::MissingAccountProof { address: addr }
        );
    }

    #[test]
    fn invalid_encoding_is_rejected() {
        let err = QmdbWitnessPool::decode(&[Bytes::from_static(&[0x02, 0x00])]).unwrap_err();
        assert_eq!(err, QmdbWitnessError::InvalidProofEncoding);
    }

    /// Proofs that `cloakroom` served with `eth_getMultiProof` at block 5 of a one-validator
    /// network on Tempo's dev genesis: pathUSD's account, its slot 4 and absent slot 0, and an
    /// absent account. `other_root` is block 4's state root.
    #[test]
    fn verifies_real_hankie_state_proofs() {
        use alloy_primitives::{address, b256, bytes};

        let root = b256!("dff9414de8403415636664e508059a7acd950247b441fbbd5b8438122cb3526c");
        let other_root = b256!("0bede14a565304ef83c3b648cd468913e830805ba833b561ba873ba3dc8d7ce1");
        let token = address!("20c0000000000000000000000000000000000000");
        let absent = address!("9999999999999999999999999999999999999999");

        let token_acc = bytes!(
            "010131c11e9cd9d5e89cf82f13db89b618323da83ac92d4f7a71177b1ad3db850a290000000000000000000000000000000000000000000000000000000000000000000000000000000000309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3003241fa1831636640685d62a73489fa04441b31fc654245f005ce2ccbdfc0fba81f80fffffffffefffffffffffffffdfffffebfffffbabb07000000000000000000b3010008dbc4f6ea4513931d791778c7172c035bdf5f28c98d69a50ec6f2c2db503eb37d1c6573dff2358964292354b4e09f567377ba2f748939d74dd2bf12858b0171b9e41097fecbe254daf52dddbbc180bbe8691c95a23182cdc41f94685161dab03674a1648cf1787b195ed5ff69a5ad270672b636aefc88cc560a01070a84d1199efd04cd61b157f954f0f90ff40c4601f27d5291fc3e40efbaef0a5d9d3d298850619bba939fc8eea24a5b0c6a53c1386da37850cca477f6dbf2f45e86a1296824baa9b0c2711888114da84a8775f97a4fd42d8a6e894463a510f9c2282f29bea39241c8fd3a30fe5d1459293e40a410978bb0942491c40182edcfd7d375a8f2ff01fc81670dc8d2a64488d910a6e524c023e5e2b86c38a59a3b675c86f7b6c55843a173071775cb8be43a6043cc820173e5f9282c18c625abd043a9123d480415f0"
        );
        let slot4 = bytes!(
            "01010b37b795cb49b4aad1d4d6a8e6a31c2a78b866b90681743d1b260131e036427f0155534400000000000000000000000000000000000000000000000000000000060f0bc72407a443628310e84c2ae75f72820ea7f89c7a666916f7f99b09b2f4b9a50180fffffffffefffffffffffffffdfffffebfffffbabb07000000000000000000b30100070226ee88a6a4f7862a41e2cfdac76592eaec99f50368e580a94d664b4068ead07ee400a671cab215c3f505fd0ecc050af319074fbacf826cc6614542105b8ee9b0d3390c8e31bfc3b4dc6fb23df1aa56d608a471217df429bd2e6b6513b38544aeb0f8de261dd33fbf9957029366901ac034f0f09b3deed3e18637a73159aea20e874ce019d862e3fd56fdc54dfb4a3c9d1e44a34b2ded7e47c62c51cd47228edf62b45fba03ada6aa70eca64e5e9eb825ec8290d3e31e1396ee17b4f0cb86d13b0ded129d60ec9bfbd946f9dfc0ac863b31b7bfbd154eaaf80a9fd4f7b228be01fc81670dc8d2a64488d910a6e524c023e5e2b86c38a59a3b675c86f7b6c55843a173071775cb8be43a6043cc820173e5f9282c18c625abd043a9123d480415f0"
        );
        let slot0 = bytes!(
            "005f55da4360c0d2d4d67b1cd31ea450b8aff73995033d4599f857fd2e4183ec17003e80fffffffffefffffffffffffffdfffffebfffffbabb07000000000000000000b3010008dbc4f6ea4513931d791778c7172c035bdf5f28c98d69a50ec6f2c2db503eb37dcd52262171b0f09b5404b483880920174b54c742b07bc1242e10abb0830e2997cdbc1cdd1c1ab5e70fe5641a4413366c21f2d4342e5ab569be0df10ae6a34d908e12633f69c4bf8841b5c2a63105bf56148ef37f1602c440c18fc315a7faf56a9fc3e506c16197b0ccaf198cf3d1c1d88e224cf343fd349ffd83a138d7945662c2061020a7f3207de55e7f3aa97a863387632721d5d5c513beca62e237df0071f4d730773fa321092bd583c2efcbdb5886bc81c9b7c18bb1f22f117573589c939241c8fd3a30fe5d1459293e40a410978bb0942491c40182edcfd7d375a8f2ff01fc81670dc8d2a64488d910a6e524c023e5e2b86c38a59a3b675c86f7b6c55843a173071775cb8be43a6043cc820173e5f9282c18c625abd043a9123d480415f05f184dc3b90f140131dce5f11ea329f88d4d26af9c85144b5d4c2e45944a6274010000000000000000000000000000000000000000000000000000000000000001604ab3a65f9952e7a36f3cd887d78d1513cb05c4e2a961e6fbe3c34b169e3d91"
        );
        let absent_acc = bytes!(
            "000ceae745e83797cd27305e315a9c5b35b9beb607046911c742e9f45bbab6eae800a50180fffffffffefffffffffffffffdfffffebfffffbabb07000000000000000000b30100070226ee88a6a4f7862a41e2cfdac76592eaec99f50368e580a94d664b4068ead07ee400a671cab215c3f505fd0ecc050af319074fbacf826cc6614542105b8ee9b0d3390c8e31bfc3b4dc6fb23df1aa56d608a471217df429bd2e6b6513b38544aeb0f8de261dd33fbf9957029366901ac034f0f09b3deed3e18637a73159aea20e874ce019d862e3fd56fdc54dfb4a3c9d1e44a34b2ded7e47c62c51cd47228edf62b45fba03ada6aa70eca64e5e9eb825ec8290d3e31e1396ee17b4f0cb86d13b0ded129d60ec9bfbd946f9dfc0ac863b31b7bfbd154eaaf80a9fd4f7b228be01fc81670dc8d2a64488d910a6e524c023e5e2b86c38a59a3b675c86f7b6c55843a173071775cb8be43a6043cc820173e5f9282c18c625abd043a9123d480415f00b37b795cb49b4aad1d4d6a8e6a31c2a78b866b90681743d1b260131e036427f0155534400000000000000000000000000000000000000000000000000000000060f0bc72407a443628310e84c2ae75f72820ea7f89c7a666916f7f99b09b2f4b9"
        );

        let pool = QmdbWitnessPool::decode(&[token_acc, slot4, slot0, absent_acc]).unwrap();

        let acc = pool.account(root, token).unwrap().expect("pathUSD account");
        assert_ne!(acc.code_hash, B256::ZERO);
        assert_eq!(
            pool.storage(root, token, U256::from(4)).unwrap(),
            U256::from_be_bytes(
                b256!("5553440000000000000000000000000000000000000000000000000000000006").0
            )
        );
        assert_eq!(pool.storage(root, token, U256::ZERO).unwrap(), U256::ZERO);
        assert!(pool.account(root, absent).unwrap().is_none());

        assert_eq!(
            pool.account(other_root, token).unwrap_err(),
            QmdbWitnessError::InvalidProof {
                state_root: other_root
            }
        );
        assert_eq!(
            pool.storage(root, token, U256::from(2)).unwrap_err(),
            QmdbWitnessError::MissingStorageProof {
                address: token,
                slot: U256::from(2),
            }
        );
    }
}

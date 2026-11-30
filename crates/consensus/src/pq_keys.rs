//! Keys for the post-quantum p2p handshake prototype.
//!
//! With `--consensus.pq-p2p-keys <DIR>`, keys load from:
//!
//! - `DIR/local.seed`: the hex SLH-DSA seed followed by the Classic McEliece seed.
//! - `DIR/peers/<identity>.pq`: a peer's raw SLH-DSA public key followed by its raw Classic
//!   McEliece public key, where `<identity>` is the peer's hex ed25519 public key.
//!
//! Without it, every key derives from the public identity, which is insecure and only fit for
//! devnets.

use std::path::{Path, PathBuf};

use alloy_primitives::hex;
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_stream::pq::{
    self, Directory, LocalKeys, MCELIECE_PUBLIC_KEY_BYTES, McEliecePublicKey, PeerKeys, SlhDsa as _,
};
use eyre::{WrapErr as _, ensure};
use tracing::warn;

/// SLH-DSA parameter set co-signing p2p handshakes.
pub(crate) type SlhDsa = pq::Sha2_128f;

/// Size of the Classic McEliece key generation seed, in bytes.
const MCELIECE_SEED_BYTES: usize = 32;

/// Returns the local post-quantum keys and the directory of peer keys, read from `dir` if set
/// and derived from public identities otherwise.
pub(crate) fn load(
    dir: Option<&Path>,
    signing_key: PrivateKey,
) -> eyre::Result<(LocalKeys<PrivateKey, SlhDsa>, Directory<PublicKey>)> {
    let Some(dir) = dir else {
        warn!(
            "--consensus.pq-p2p-keys is not set; deriving post-quantum p2p keys from public \
             identities, which is insecure and only fit for devnets"
        );
        return Ok((
            pq::devnet::local_keys(signing_key),
            pq::devnet::directory::<PublicKey, SlhDsa>(),
        ));
    };

    let path = dir.join("local.seed");
    let seed = std::fs::read_to_string(&path)
        .wrap_err_with(|| format!("failed to read {}", path.display()))?;
    let seed = hex::decode(seed.trim())
        .wrap_err_with(|| format!("{} is not valid hex", path.display()))?;
    ensure!(
        seed.len() == SlhDsa::SEED_BYTES + MCELIECE_SEED_BYTES,
        "{} must hold {} bytes, found {}",
        path.display(),
        SlhDsa::SEED_BYTES + MCELIECE_SEED_BYTES,
        seed.len(),
    );
    let (slh_dsa_seed, mceliece_seed) = seed.split_at(SlhDsa::SEED_BYTES);
    let mceliece_seed = mceliece_seed.try_into().expect("length checked above");
    let local = LocalKeys::new(
        signing_key,
        slh_dsa_seed,
        pq::mceliece_keypair(mceliece_seed),
    );

    let peers = dir.join("peers");
    Ok((
        local,
        Directory::with_resolver(move |identity| read_peer(&peers, identity)),
    ))
}

/// Returns the path of the published keys of `identity` under `peers`.
fn peer_path(peers: &Path, identity: &PublicKey) -> PathBuf {
    peers.join(format!("{}.pq", hex::encode(identity)))
}

/// Reads the published keys of `identity`, or `None` if they are missing or malformed, which
/// fails the handshake with that peer.
fn read_peer(peers: &Path, identity: &PublicKey) -> Option<PeerKeys> {
    let path = peer_path(peers, identity);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            warn!(%error, path = %path.display(), "no post-quantum keys for peer");
            return None;
        }
    };
    if bytes.len() != SlhDsa::PUBLIC_KEY_BYTES + MCELIECE_PUBLIC_KEY_BYTES {
        warn!(
            len = bytes.len(),
            path = %path.display(),
            "malformed post-quantum keys for peer"
        );
        return None;
    }
    let (slh_dsa, mceliece) = bytes.split_at(SlhDsa::PUBLIC_KEY_BYTES);
    Some(PeerKeys {
        slh_dsa: slh_dsa.to_vec(),
        mceliece: McEliecePublicKey::from_bytes(mceliece)?,
    })
}

#[cfg(test)]
mod tests {
    use commonware_cryptography::Signer as _;

    use super::*;

    /// Writes the published keys of `keys` as a peer file under `dir`.
    fn publish(dir: &Path, keys: &LocalKeys<PrivateKey, SlhDsa>) {
        let public = keys.public_keys();
        let path = peer_path(&dir.join("peers"), &keys.signer().public_key());
        std::fs::write(
            path,
            [&public.slh_dsa[..], public.mceliece.as_bytes()].concat(),
        )
        .unwrap();
    }

    #[test]
    fn loads_keys_from_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("peers")).unwrap();
        let seed = [7u8; SlhDsa::SEED_BYTES + MCELIECE_SEED_BYTES];
        std::fs::write(dir.path().join("local.seed"), hex::encode(seed)).unwrap();

        let signer = PrivateKey::from_seed(1);
        let (local, directory) = load(Some(dir.path()), signer.clone()).unwrap();
        let (slh_dsa_seed, mceliece_seed) = seed.split_at(SlhDsa::SEED_BYTES);
        let expected = LocalKeys::<_, SlhDsa>::new(
            signer,
            slh_dsa_seed,
            pq::mceliece_keypair(mceliece_seed.try_into().unwrap()),
        );
        assert_eq!(local.public_keys().slh_dsa, expected.public_keys().slh_dsa);
        assert_eq!(
            local.public_keys().mceliece.as_bytes(),
            expected.public_keys().mceliece.as_bytes()
        );

        // A published peer resolves; an unpublished or truncated one does not.
        let peer = pq::devnet::local_keys::<_, SlhDsa>(PrivateKey::from_seed(2));
        publish(dir.path(), &peer);
        let resolved = directory.get(&peer.signer().public_key()).unwrap();
        assert_eq!(resolved.slh_dsa, peer.public_keys().slh_dsa);
        assert_eq!(
            resolved.mceliece.fingerprint(),
            peer.public_keys().mceliece.fingerprint()
        );
        assert!(
            directory
                .get(&PrivateKey::from_seed(3).public_key())
                .is_none()
        );
        let truncated = PrivateKey::from_seed(4).public_key();
        std::fs::write(peer_path(&dir.path().join("peers"), &truncated), [0u8; 32]).unwrap();
        assert!(directory.get(&truncated).is_none());
    }

    #[test]
    fn rejects_malformed_seed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("local.seed"), hex::encode([0u8; 16])).unwrap();
        let err = load(Some(dir.path()), PrivateKey::from_seed(1))
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("must hold 80 bytes, found 16"),
            "{err}"
        );
    }
}

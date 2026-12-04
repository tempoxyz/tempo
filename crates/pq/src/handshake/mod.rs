//! A hybrid post-quantum handshake for Tempo's consensus p2p network: commonware's SAKE with an
//! X25519 + ML-KEM-768 key exchange ([crate::kem]) and Ed25519 + ML-DSA-65 signatures
//! ([crate::hybrid]) (<https://github.com/commonwarexyz/monorepo/issues/5905>, "Handshake").
//!
//! Nothing here reimplements SAKE. Commonware's [Sake] is generic over its key exchange
//! (commonwarexyz/monorepo#5914) and authenticates a peer under the key its peer set registers
//! for it (#5915, #5920), so the hybrid handshake is [Sake] with three choices:
//!
//! - **signer**: [hybrid::PrivateKey], whose Ed25519 half is the validator's identity;
//! - **KEM**: [X25519MlKem768];
//! - **name**: the Ed25519 public key, so the p2p network, its peer sets and every consumer of
//!   peer identities keep `ed25519::PublicKey`.
//!
//! A peer's name is not its (hybrid) key, so each peer is registered with a labeled [Suite] that
//! carries its hybrid key, which the [Directory] builds from the peer's Ed25519 identity and its
//! registered ML-DSA-65 key. Labeled suites run SAKE V2, which commits both names next to both
//! hybrid keys before every signature.
//!
//! # Protocol
//!
//! ```text
//! Dialer D                                                           Listener L
//!   |-- D's name: Ed25519 key (32 B) -------------------------------->|  bouncer -> suites
//!   | (dk, ek) = generate X25519 + ML-KEM-768                          |  registered for D
//!   |-- Syn(t_D, ek, sig_D) ------------------------------- 4,597 B --->|
//!   |                                    verify sig_D (both halves) under the key in D's suite
//!   |                                   (ct, secret) = encapsulate to ek
//!   |<- SynAck(t_L, ct, sig_L, confirmation_l2d) ------------ 4,533 B --|
//!   | verify sig_L (both halves) under the key in L's suite            |
//!   | secret = decapsulate ct, check confirmation_l2d                  |
//!   |-- Ack(confirmation_d2l) ------------------------------------ 32 B ->|  check confirmation_d2l
//!   |<=============== ChaCha20-Poly1305 records (CUPS) ===============>|
//! ```
//!
//! The transcript is SAKE V2's (see commonware's `handshake::sake`): `N_D, N_L, t_D, L, D, X`
//! before `sig_D`, then `t_L, Y` before `sig_L`, then the 64-byte shared secret before the key
//! confirmations. The whole encapsulation key `X` and ciphertext `Y` precede the shared secret,
//! which is what makes the KEM's plain concatenation of the two secrets sound (see [crate::kem]).
//!
//! # Security
//!
//! Reading or altering a session needs a break of both X25519 and ML-KEM-768. Impersonating a peer
//! needs a forgery of both Ed25519 and ML-DSA-65, or a false binding in the registered suites. A
//! valid `Syn` can be replayed within the accepted timestamp window, but only the holder of the
//! decapsulation key can produce the final confirmation. Fresh ephemeral keys provide forward
//! secrecy against later compromise of identity keys. Identities are not hidden.

mod directory;

pub use directory::Directory;

use crate::{hybrid, kem::X25519MlKem768};
use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
use commonware_stream::{
    SakeCups, SakeCupsSuite,
    cups::{self, Cups},
    sake::{self, Sake},
};
use std::time::Duration;

/// The hybrid SAKE handshake: Ed25519 + ML-DSA-65 signatures, X25519 + ML-KEM-768 key exchange,
/// peers named by their Ed25519 identity.
pub type HybridSake = Sake<hybrid::PrivateKey, X25519MlKem768, ed25519::PublicKey>;

/// [Cups] records over a [HybridSake] handshake, sealed with ChaCha20-Poly1305: the
/// [Upgrader](commonware_stream::Upgrader) to hand to a p2p network.
pub type HybridSakeCups =
    SakeCups<hybrid::PrivateKey, ChaCha20Poly1305, X25519MlKem768, ed25519::PublicKey>;

/// How to connect to one peer of a [HybridSakeCups] network. See [Directory::suite].
pub type Suite = SakeCupsSuite<hybrid::PublicKey>;

/// Returns the upgrader that authenticates the local peer with `signer` and seals records with
/// CUPS `version`.
pub fn upgrader(
    signer: hybrid::PrivateKey,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
    version: cups::Version,
) -> HybridSakeCups {
    Cups::new(
        Sake {
            name: signer.ed25519().public_key(),
            signer,
            kem: X25519MlKem768,
            synchrony_bound,
            max_handshake_age,
            // Every suite of a peer named by its Ed25519 key is labeled, which always runs V2.
            // Set it here as well, so no configuration names a version that leaves names out.
            version: sake::Version::V2,
        },
        version,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::ml_dsa;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use commonware_stream::Upgrader as _;
    use commonware_utils::{test_rng, vec::NonEmptyVec};
    use test_case::test_case;

    const NAMESPACE: &[u8] = b"test_namespace";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    /// The hybrid keys of a dialer and a listener, and a directory binding both.
    struct Peers {
        dialer: hybrid::PrivateKey,
        listener: hybrid::PrivateKey,
        directory: Directory,
    }

    impl Peers {
        fn new() -> Self {
            let mut rng = test_rng();
            let dialer = hybrid::PrivateKey::random(&mut rng);
            let listener = hybrid::PrivateKey::random(&mut rng);
            let directory = [&dialer, &listener]
                .into_iter()
                .map(|key| {
                    let key = key.public_key();
                    (key.ed25519().clone(), key.ml_dsa().clone())
                })
                .collect();
            Self {
                dialer,
                listener,
                directory,
            }
        }

        fn upgrader(signer: &hybrid::PrivateKey) -> HybridSakeCups {
            upgrader(
                signer.clone(),
                Duration::from_secs(1),
                Duration::from_secs(1),
                cups::Version::V1,
            )
        }

        fn dialer_id(&self) -> ed25519::PublicKey {
            self.dialer.ed25519().public_key()
        }

        fn listener_id(&self) -> ed25519::PublicKey {
            self.listener.ed25519().public_key()
        }
    }

    /// The dialer's result, and the listener's: the authenticated name, or the error's text.
    type Outcome = (Result<(), String>, Result<ed25519::PublicKey, String>);

    /// Runs a dialer that registers the listener under `dialer`'s directory against a listener
    /// that registers the dialer under `listener`'s directory. The listener's bouncer admits the
    /// claimed dialer if `admit`. Each side exchanges one message once connected.
    fn run(peers: &Peers, dialer: Directory, listener: Directory, admit: bool) -> Outcome {
        let (dialer_up, listener_up) = (
            Peers::upgrader(&peers.dialer),
            Peers::upgrader(&peers.listener),
        );
        let listener_id = peers.listener_id();
        let listener_suite = dialer.suite(&listener_id);
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let listen = context.child("listener").spawn(move |context| async move {
                let result = listener_up
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |name| async move {
                            admit.then(|| NonEmptyVec::new(listener.suite(&name)))
                        },
                        listener_stream,
                        listener_sink,
                    )
                    .await;
                match result {
                    Ok((name, _, mut sender, mut receiver)) => {
                        assert_eq!(receiver.recv().await.unwrap().coalesce(), b"hello");
                        sender.send(&b"world"[..]).await.unwrap();
                        Ok(name)
                    }
                    Err(err) => Err(err.to_string()),
                }
            });
            let dialed = dialer_up
                .dial(
                    context.child("dialer"),
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    listener_id,
                    listener_suite,
                    dialer_stream,
                    dialer_sink,
                )
                .await;
            let dialed = match dialed {
                Ok((mut sender, mut receiver)) => {
                    sender.send(&b"hello"[..]).await.unwrap();
                    assert_eq!(receiver.recv().await.unwrap().coalesce(), b"world");
                    Ok(())
                }
                Err(err) => Err(err.to_string()),
            };
            (dialed, listen.await.unwrap())
        })
    }

    /// Returns a directory binding `key`'s Ed25519 identity to an unrelated ML-DSA-65 key, and
    /// `other` to its own.
    fn wrong_ml_dsa_key(key: &hybrid::PrivateKey, other: &hybrid::PrivateKey) -> Directory {
        let other = other.public_key();
        [
            (
                key.ed25519().public_key(),
                ml_dsa::PrivateKey::random(test_rng()).public_key(),
            ),
            (other.ed25519().clone(), other.ml_dsa().clone()),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn handshake_authenticates_and_exchanges_messages() {
        let peers = Peers::new();
        let (dialed, listened) = run(
            &peers,
            peers.directory.clone(),
            peers.directory.clone(),
            true,
        );
        dialed.unwrap();
        assert_eq!(listened.unwrap(), peers.dialer_id());
    }

    #[test]
    fn name_is_ed25519_identity() {
        let peers = Peers::new();
        assert_eq!(Peers::upgrader(&peers.dialer).name(), peers.dialer_id());
    }

    /// A peer without a registered key gets the keyed suite, under which its Ed25519 name does
    /// not decode as a hybrid key: the dial fails before it sends anything.
    #[test]
    fn dialer_rejects_listener_without_key() {
        let peers = Peers::new();
        let dialer_only: Directory = [(peers.dialer_id(), peers.dialer.ml_dsa().public_key())]
            .into_iter()
            .collect();
        let (dialed, listened) = run(&peers, dialer_only, peers.directory.clone(), true);
        assert!(dialed.is_err());
        assert!(listened.is_err());
    }

    #[test]
    fn listener_rejects_dialer_without_key() {
        let peers = Peers::new();
        let listener_only: Directory =
            [(peers.listener_id(), peers.listener.ml_dsa().public_key())]
                .into_iter()
                .collect();
        let (dialed, listened) = run(&peers, peers.directory.clone(), listener_only, true);
        assert!(dialed.is_err());
        assert!(listened.is_err());
    }

    #[test]
    fn listener_rejects_peer_refused_by_bouncer() {
        let peers = Peers::new();
        let (dialed, listened) = run(
            &peers,
            peers.directory.clone(),
            peers.directory.clone(),
            false,
        );
        assert!(dialed.is_err());
        assert!(listened.unwrap_err().contains("peer rejected"));
    }

    /// A wrong ML-DSA-65 key on either side fails the handshake: the ML-DSA half of the peer's
    /// signature does not verify under it, or the dialer commits a listener key other than the
    /// listener's own.
    #[test_case(true ; "in the listener's directory")]
    #[test_case(false ; "in the dialer's directory")]
    fn wrong_ml_dsa_key_rejected(listener_side: bool) {
        let peers = Peers::new();
        let (dialer, listener) = if listener_side {
            (
                peers.directory.clone(),
                wrong_ml_dsa_key(&peers.dialer, &peers.listener),
            )
        } else {
            (
                wrong_ml_dsa_key(&peers.listener, &peers.dialer),
                peers.directory.clone(),
            )
        };
        let (dialed, listened) = run(&peers, dialer, listener, true);
        assert!(dialed.is_err());
        assert!(listened.is_err());
    }
}
